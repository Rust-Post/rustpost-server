# DANE for SMTP

Outgoing mail is protected with DANE (RFC 7672): an MX host whose TLSA
records are signed with DNSSEC only gets mail over TLS, with a certificate
those records describe. The server also tells administrators what to
publish so that DANE senders do the same for mail coming in. The code is in
`crates/rp-dane` (TLSA records, the certificate check, validated lookups),
`crates/rp-queue/src/dane.rs` (the per-host decision) and the admin DNS
check (`crates/rp-admin-api/src/check.rs`).

Statements marked **(unverified)** were not confirmed against real DNS or
real servers; section 9 lists them with how to check each.

Sources (no other mail server's source code was read): RFC 7672 (DANE for
SMTP), RFC 7671 (DANE operational guidance), RFC 6698 (TLSA), RFC
4033-4035 and 6840 (DNSSEC), RFC 5155 and 9276 (NSEC3), RFC 7435
(opportunistic security), RFC 8461 section 2 (MTA-STS and DANE), and
Postfix's TLS_README for the operational picture.

---

## 1. What DNSSEC and DANE give

Without them, outgoing TLS is opportunistic: STARTTLS when offered, the
certificate checked and traced but not enforced (`crates/rp-queue/src/tls.rs`).
Anyone on the path can strip STARTTLS or present any certificate, and the
mail goes anyway.

DNSSEC signs DNS data, so a forged MX, address or TLSA answer is detected.
DANE uses that to publish, per MX host, which certificate or key to expect
(`_25._tcp.<host> TLSA`). A sender that validates DNSSEC then knows two
things an attacker cannot change: that the host must speak TLS, and which
certificate is genuine. A downgrade to plaintext or a forged certificate
becomes a delivery failure that is retried, not a silent leak.

DANE does not encrypt end to end and says nothing about the mailbox owner;
it protects the hop between two mail servers. MTA-STS (RFC 8461,
[mta-sts.md](mta-sts.md)) covers domains without DNSSEC; where both exist,
DANE wins.

## 2. DNSSEC validation

### 2.1 How

Answers are validated in this process with hickory's validator
(`hickory-resolver` 0.26 with the `dnssec-aws-lc-rs` feature: the same
aws-lc-rs that rustls uses; `dnssec-ring` is the other option and is not
used). The feature was already compiled into the binary through
`mail-auth`, so no crate was added. The chain of trust starts at the root
zone's key-signing keys built into hickory, KSK-2017 (tag 20326) and
KSK-2024 (tag 38696). Each answer comes back:

| Status | Meaning | What delivery does |
|---|---|---|
| secure | signed, chain of trust to the root | DANE can apply |
| insecure | provably unsigned: a DS record is proven absent (NSEC or NSEC3) at or above the name | as without DANE |
| bogus | anything else: bad signatures, missing ones, a broken chain, "indeterminate" | the lookup failed (RFC 7672, 2.1.1) |

Negative answers are validated too: a secure NODATA or NXDOMAIN needs an
NSEC or NSEC3 proof, so "there is no TLSA record" is secure only when
proven. NSEC3 follows RFC 9276: more than 100 extra iterations count as
insecure, more than 500 as bogus (hickory's defaults). Zones signed only
with algorithms hickory does not implement count as insecure.

The configured resolver (`[outbound] nameservers`, or the system's) only
has to pass DNSSEC records along when asked (the DO bit). It does not have
to validate, and its AD bit is never read.

### 2.2 Why not trust the resolver's AD bit

Trusting the AD bit is only safe with a validating resolver on the same
host or a protected link, which most installations do not have. The VPC
resolver on AWS (Route 53 Resolver) does not validate unless DNSSEC
validation is switched on in its configuration; Docker's embedded resolver
forwards to whatever the host uses. Validating here works with any of them
as long as they pass the records along, and the result does not depend on
how a resolver we do not control is configured.

The AWS VPC resolver does not pass them along. Asked for `. DNSKEY` with
the DO bit, it answers the keys without their RRSIG, and with neither the
DO nor the AD flag. Through Docker's embedded resolver the server got
SERVFAIL. Either way the probe in 2.3 fails and DANE is off. For that
reason the compose files in `deploy/` set the container's resolvers to
1.1.1.1 and 9.9.9.9. Docker's embedded resolver forwards to them with the
records intact. `[outbound] nameservers` alone is not enough, because the
admin console's DNS check (section 6) uses the system resolver.

### 2.3 Modes and the probe

`[outbound] dnssec`:

- `auto` (default): before the first validated lookup (and at startup, so
  the log says it), the resolver is asked for the root's DNSKEY RRset. If
  that validates, every lookup is validated. If not (the resolver strips
  DNSSEC records), the server logs a warning, treats every answer as
  insecure (so DANE never applies) and asks again every 10 minutes. Once
  the probe succeeded, validation stays on until restart: a later failure
  is then a bogus answer, not a reason to stop validating.
- `validate`: always validate. With a resolver that strips the records,
  every signed domain is bogus and every unsigned one cannot be proven
  insecure: nothing is delivered. For resolvers known to pass DNSSEC.
- `off`: never validate; DANE never applies.

`[outbound] dane = false` also turns validation off (it only serves DANE
so far). `dnssec_trust_anchor` replaces the root keys with DNSKEY records
from a file, for closed networks and tests.

### 2.4 Limits

- The validating resolver does not read the hosts file (an entry there has
  no proof and would look bogus).
- hickory judges the NSEC proof in an answer that is a CNAME followed by a
  denial at the CNAME's target against the name asked for, and calls it
  bogus. On a bogus answer the CNAME and its target are therefore asked
  for one at a time, each validated; the result is secure only if both
  are.
- Lookups and validation results are cached for their TTL (validation
  results of failures shortly, as hickory does).
- The validating resolver asks its name servers one at a time. With
  several asked at once, hickory 0.26 gives up on a truncated answer when
  a second truncated one arrives after the first switched to TCP; signed
  answers often exceed the UDP size, and the TCP retry must happen.
- Other lookups of the server (SPF, DKIM, DMARC, blocklists, key
  discovery) are not validated by this; they keep their own resolvers.

## 3. Outbound: the decision per MX host

For each destination domain (smarthosts are not affected: they always get
TLS with a web PKI certificate check):

1. **MX lookup**, validated. Bogus: the whole destination is deferred
   (`4.4.3`, nothing is tried). Otherwise remember whether the MX RRset is
   secure. Without MX records the domain is its own MX host (RFC 5321,
   5.1) and the status of that denial stands in for the MX RRset's.
2. For each host in preference order (RFC 7672, 2.2.1: a host with TLSA
   records never jumps ahead of a better one without):
   1. **A and AAAA**, both looked up, validated. A bogus family skips the
      host; a family whose lookup fails otherwise is left out when the
      other one answers. The addresses are secure when every family that gave
      records is secure (a family without records does not count).
   2. **TLSA base domains** (2.2.2, 2.2.3), only if the MX RRset and the
      addresses are secure: the host name; with a CNAME on the way, the
      fully expanded name first and then the host name; the host name
      alone when the CNAME is secure and its target is not; none when the
      CNAME is insecure.
   3. **TLSA lookup** at `_25._tcp.<base>` for each base in turn, validated
      (a CNAME at that name is followed):

| TLSA RRset at the base | The host gets | `tlsPolicy` |
|---|---|---|
| secure, at least one usable record | STARTTLS required; the certificate must match a record | `dane` |
| secure, no usable record | STARTTLS required; the certificate is not checked (2.2) | `dane-encrypt-only` |
| securely denied, or insecure | the next base; after the last, as without DANE | `opportunistic` |
| lookup failed or bogus | the host is skipped | `dane-fail: …` |

Usable records (3.1, RFC 7671 section 4): usage DANE-TA(2) or DANE-EE(3),
selector 0 (certificate) or 1 (SubjectPublicKeyInfo), matching type 0
(exact), 1 (SHA-256) or 2 (SHA-512), with data of the right length.
PKIX-TA(0) and PKIX-EE(1) are unusable for SMTP (3.1.3), as are unknown
values.

The connection, under `dane` or `dane-encrypt-only`:

| What happens | Result |
|---|---|
| STARTTLS not offered, or refused | host failed `4.7.10`; next host |
| handshake fails, or the certificate matches no record (`dane`) | host failed `4.7.5`; next host; never a plaintext retry |
| TLS established | the transaction runs as usual |

Certificate matching (3.2, `rp_dane::verify`):

- DANE-EE: the server certificate matches the record; its names and its
  dates are ignored (3.1.1).
- DANE-TA: a certificate in the chain the server sent (not the server
  certificate itself) matches the record; the server certificate must
  chain to it, be within its dates and carry one of the reference
  identifiers (3.2.2): the TLSA base domain, the MX host name, and the
  destination domain (the MX RRset is secure whenever DANE applies). Name
  matching is webpki's: DNS-IDs only, wildcards only as the whole leftmost
  label; a certificate with only a CN-ID does not match (3.2.3 allows
  that fallback; it is not implemented). webpki also requires the
  serverAuth extended key usage when the certificate has the extension.
- Handshake signatures are always verified against the server
  certificate, so the session is bound to the key that matched.

SNI carries the TLSA base domain (8.1). With `opportunistic`, nothing
changes from before: STARTTLS when offered, the web PKI check traced,
plaintext retry after a failed handshake.

When no host takes the message, its recipients are deferred with the last
host's reason and retried on the usual schedule; after the retry period
they bounce like any other undeliverable mail.

## 4. Tracing

The `attempt` event of the tracking center carries `tlsPolicy`, the
policy of the host the transaction ran with or, if none did, the last one
recorded: `opportunistic`, `dane`, `dane-encrypt-only`, `required`
and the other MTA-STS values ([mta-sts.md](mta-sts.md) 5), `smarthost`,
or `dane-fail: <why>` (bogus MX or
addresses, a failed TLSA lookup, no STARTTLS or STARTTLS refused other
than with `421`, data after the STARTTLS reply, a TLS handshake that
fails in TLS itself, such as a certificate that matches nothing). A host
under DANE that fails for another reason (a timeout, the TLS handshake's
included, a dropped connection, a `421` greeting or a `421` to STARTTLS)
keeps `dane` or `dane-encrypt-only`. It is null for local delivery and when
nothing was recorded. The
note on the reply of a DANE delivery says `(DANE)` or `(DANE, encryption
only)`, and `tls.verified` is true when TLSA records authenticated the
certificate. The log line `delivery attempt` has the same `tls_policy`.

## 5. Publishing: mail coming in

For DANE senders to authenticate this server:

1. The domain's zone is signed and its DS record is at the registrar, so
   its MX RRset is secure.
2. The hostname's zone is signed too, so its A/AAAA records are secure.
3. A TLSA record at `_25._tcp.<hostname>`, recommended `3 1 1` with the
   SHA-256 of the public key of the `[tls]` certificate (RFC 7672, 3.1):

```
_25._tcp.mail.example.org. 3600 IN TLSA 3 1 1 <sha256 of the SubjectPublicKeyInfo>
```

`3 1 1` names the key, not the certificate, so renewals that keep the key
(certbot `--reuse-key`) keep matching. To change the key:

1. Put the new certificate in place, but do not restart yet: the server
   reads `[tls]` at startup only, so it keeps serving the old one.
2. Publish the new record next to the old one (`rustpost dns` and the
   console show both, the new one as `dane.next_key` until it is in DNS).
3. Wait at least the TLSA TTL, so caches have both.
4. Restart. Remove the old record after another TTL.

Publishing the new record alone, or restarting first, makes DANE senders
defer mail to this server until DNS catches up.

`rustpost dns <domain>` prints everything a domain and the server should
publish. For the live test server (keys shortened):

```
; rustpost.org
rustpost.org. MX 10 mail.rustpost.org.
rustpost.org. TXT "v=spf1 mx -all"
_dmarc.rustpost.org. TXT "v=DMARC1; p=quarantine; rua=mailto:postmaster@rustpost.org"
autoconfig.rustpost.org. CNAME mail.rustpost.org.
autodiscover.rustpost.org. CNAME mail.rustpost.org.
_submissions._tcp.rustpost.org. SRV 0 1 465 mail.rustpost.org.
_imaps._tcp.rustpost.org. SRV 0 1 993 mail.rustpost.org.
_autodiscover._tcp.rustpost.org. SRV 0 1 443 mail.rustpost.org.
rsa-20261127._domainkey.rustpost.org. TXT "v=DKIM1; k=rsa; p=MIIB…"
ed-20261127._domainkey.rustpost.org. TXT "v=DKIM1; k=ed25519; p=…"
; rustpost.org. DS: sign the zone with DNSSEC and publish its DS record at the parent
; this server (mail.rustpost.org), for DANE
_25._tcp.mail.rustpost.org. TLSA 3 1 1 <sha256 of the key of the [tls] certificate>
```

`rustpost dns <domain> --check` looks each up (through the system
resolver, validating as in 2.3 `auto`) and prints its status and detail.

## 6. Admin checks

The DNS check (docs/admin-api.md, "DNS check and DKIM keys") has these
entries, in its usual shape:

| List | Purpose, type, name | `ok` when | Otherwise |
|---|---|---|---|
| `records` | `dnssec`, `DS`, the domain | its MX RRset validates as secure | `missing` (no MX records, or no such name); `warning` `dnssec.insecure`; `mismatch` `dnssec.bogus` |
| `server` | `dnssec`, `DS`, the hostname | its A RRset validates as secure | same (`missing`: no A record) |
| `server` | `dane`, `TLSA`, `_25._tcp.<hostname>`, value `3 1 1` of the served key | a secure, usable record covers the chain the server serves | `missing`; `warning` `dane.insecure` (not signed: senders ignore it); `mismatch` `dane.other_key` (DANE senders defer mail to us now), `dane.unusable` (only PKIX or unknown usages: senders require TLS but cannot authenticate), `dnssec.bogus` |
| `server` | `dane`, second entry, value `3 1 1` of the key in the certificate file | the new key is covered too | `warning` `dane.next_key` (publish it before restarting) |

Every one can also be `error` `dnssec.unavailable` (the system resolver
does not pass DNSSEC records along), `dns.timeout` or `dns.failed`. `found`
holds `secure`, `insecure` or `bogus` for `dnssec`, and the published
records in presentation format for `dane`. The second `dane` entry only
exists while the file and the running server disagree; without `[tls]`
there are no `dane` entries. "Covers" means: a DANE-EE record matches the
server certificate, or a DANE-TA record matches another certificate of the
chain; names and dates are not checked here.

## 7. Configuration

```toml
[outbound]
dane = true                 # default
dnssec = "auto"             # auto | validate | off; default auto
# dnssec_trust_anchor = "/etc/rustpost/trust-anchor.txt"   # tests only
# nameservers = ["127.0.0.1:53"]   # the resolver to ask, as before
```

## 8. Security considerations

- In `auto` mode an attacker who can block or strip DNSSEC records
  between this server and its resolver at startup (and again at each
  probe) turns DANE off; mail then goes out opportunistically, as it did
  before DANE. Use `validate` with a resolver that is known to pass
  DNSSEC records, ideally on the same host, to close that.
- Once validation is on, stripping or forging signatures makes answers
  bogus, which defers mail; it never makes a signed domain look unsigned.
  Proving a zone unsigned needs a signed denial of its DS record.
- Answers travel from the resolver over plain UDP/TCP; validation is what
  protects them, so the resolver does not need to be trusted.
- DANE-EE ignores certificate expiry by design: a stolen key stays good
  until its TLSA record is removed and the old signatures expire.
- An MX host whose TLSA records break (a key change done wrong) stops
  receiving mail from us until fixed; the message waits, the tracking
  center says `dane-fail`, and after the retry period it bounces.
- The trust anchor is hickory's built-in root keys; a future root key
  rollover needs a hickory update (or `dnssec_trust_anchor`).

## 9. Tests, and what is unverified

Tested:

- TLSA parsing and matching for every usable usage, selector and matching
  type; unusable records ignored; DANE-EE ignoring names and dates;
  DANE-TA chains, names and expiry (`rp-dane`, unit tests).
- Validation against a signed tree served on loopback (`rp_dane::testzone`,
  ECDSA P-256 keys, NSEC): secure answers, NODATA and NXDOMAIN, CNAMEs,
  an unsigned delegation, keys that do not match the DS, a broken
  signature, and the `auto` fallback when nothing validates.
- The decision table against that tree with the fake MX
  (`crates/rp-queue/tests/dane.rs`): matching, mismatching and bogus TLSA,
  no STARTTLS, unusable records with and without STARTTLS, a secure
  denial, an unsigned zone, bogus MX records, a second MX after a failing
  first one, a CNAME'd MX host, and `dane = false`.
- `interop/dane.py`: the binary against a signed tree with RSA/SHA-256
  keys and NSEC that the script signs itself, over a STARTTLS sink
  (matching, mismatching, absent, unsigned), SNI, the tracking center's
  `tlsPolicy`, and `rustpost dns`.

- Validation against real DNS (`cargo test -p rp-dane -- --ignored`, run
  on 2026-11-29 from a development machine, through its home router and
  through 1.1.1.1 and 8.8.8.8): `example.com` and `ietf.org` secure,
  `google.com` insecure, a secure denial under `example.com`; the
  `rustpost.org` MX, the A and AAAA of `mail.rustpost.org` and its TLSA
  record secure (Route 53's signing), and that record, `3 1 1 2e4a0df6…`,
  equal to the SHA-256 of the key served on ports 443, 465 and 993
  (port 25 is blocked from there); secure TLSA RRsets for the MX hosts of
  `posteo.de`, `mailbox.org` and `freebsd.org` (one with a secure
  NXDOMAIN that needs TCP); `dnssec-failed.org` failing (SERVFAIL from
  the validating upstream).
- The resolvers on the AWS test host (EC2, Ubuntu 24.04, checked on
  2026-12-05). The VPC resolver strips DNSSEC: `dig +dnssec . DNSKEY
  @172.31.0.2` answers 3 records, with no RRSIG and neither `do` nor `ad`.
  The container logged `DNSSEC validation is unavailable` with SERVFAIL.
  1.1.1.1 passes the records along, both directly and through Docker's
  embedded resolver (`--dns 1.1.1.1` on the compose network): 4 records,
  with `do` and `ad`. After `dns:` was set in compose, both the queue and
  the admin console logged `DNSSEC validation is available`.

Unverified, and how to check:

- **(unverified)** Delivery to real DANE MX hosts. Check: run the server
  with `dnssec = "validate"` on the test host; the
  startup line `DNSSEC validation is available` must appear; send to
  domains of the DANE SMTP community's list and of internet.nl's test
  (mail test, "DANE existence/validity") and to `posteo.de` or
  `mailbox.org`, and read `tlsPolicy` (`dane`) in the tracking center;
  send to `dnssec-failed.org` (deliberately bogus) and see it deferred.
- **(unverified)** NSEC3 zones with opt-out and high iteration counts
  beyond hickory's own tests.
- **(unverified)** Inbound: that DANE senders authenticate
  `mail.rustpost.org` with the published `3 1 1` record. Check: internet.nl
  mail test, or `posttls-finger -t30 -c -l dane -P /etc/ssl/certs
  rustpost.org` from a host with Postfix, after the zone is signed and the
  TLSA record is published; then `rustpost dns rustpost.org --check`
  should say `ok` for `dnssec` and `dane`.
- **(unverified)** DANE-TA against real CA chains (the tests use rcgen
  certificates): a destination publishing `2 0 1` or `2 1 1`.
