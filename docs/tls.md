# TLS: versions, ciphers and post-quantum key exchange

One policy for every listener (SMTP, submission, IMAP, ManageSieve, HTTPS) and
for outgoing mail, ACME and key and policy lookups, in `crates/rp-tls`. It has
no settings.

| | Supported, in the order our clients offer them |
|---|---|
| Versions | TLS 1.3, TLS 1.2 |
| Key exchange | X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-1024 (TLS 1.3); X25519, P-256, P-384 |
| TLS 1.3 suites | AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305 |
| TLS 1.2 suites | ECDHE with AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305 |

Never offered or accepted: SSL, TLS 1.0 and 1.1, CBC, RC4, 3DES, static RSA,
finite-field DH, SHA-1 and MD5 suites.

- **Post-quantum first.** Traffic recorded today can be decrypted once a large
  quantum computer exists, unless the key exchange resists one. The hybrid
  groups are as strong as the stronger of their two halves.
- **Our servers choose AES-256** when the client offers it, whatever order the
  client lists its suites in. The key exchange group follows the client's
  order: a client that lists X25519 before X25519MLKEM768 gets X25519.
- **Classical peers still connect.** Opportunistic delivery to a host we share
  no TLS with goes in plaintext (`crates/rp-queue/src/tls.rs`), so refusing
  older key exchange would protect less mail, not more.
- **Old servers that cannot take a large ClientHello.** The post-quantum key
  share makes it larger than one TCP segment. When the handshake with a mail
  host fails or takes over 30 seconds, and not because of its certificate, the
  delivery connects again with classical groups only. Plaintext comes after
  that, and only for opportunistic delivery. Someone who can cut connections
  can force the classical try, but not skip the certificate check.
- **Clients inside libraries** (reqwest, object_store, sqlx) use rustls's
  default provider. The workspace turns on rustls's `prefer-post-quantum`
  feature so that they offer X25519MLKEM768 first too. They do not offer
  SecP256r1MLKEM768 or ML-KEM-1024.

## CNSA 2.0

NSA's CNSA 2.0 suite asks for ML-KEM-1024, AES-256, SHA-384 and ML-DSA-87
([TLS profile, draft](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/)).
A client that offers only ML-KEM-1024 and AES-256 gets them here, but this
server is **not CNSA 2.0 compliant**: it also accepts other peers, and its
certificates are ECDSA or RSA. Certificates can change when public certificate
authorities issue ML-DSA ones. A forged signature needs a quantum computer at
the time of the connection, so recorded traffic is not at risk from this.

Outside TLS, nothing is post-quantum yet: DKIM has no standard algorithm for it
(our keys are RSA-2048 and Ed25519), and end-to-end encryption does not use the
OpenPGP ones, which need v6 keys ([crypto.md](crypto.md)).

## Check a server

With OpenSSL 3.5 or later:

```sh
openssl s_client -connect mail.example.org:993 </dev/null | grep -E 'group|Cipher is'
openssl s_client -connect mail.example.org:25 -starttls smtp </dev/null | grep -E 'group|Cipher is'
```

Expect `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384`.
