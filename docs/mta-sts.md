# MTA-STS for outgoing mail

Outgoing mail honours MTA-STS (RFC 8461): a destination domain that
publishes a policy in `enforce` mode only gets mail on the MX hosts the
policy names, over TLS with a certificate the web PKI vouches for. The
code is in `crates/rp-queue/src/sts.rs` (records, policy files, the policy
cache), the delivery loop in `crates/rp-queue/src/lib.rs` (the decision per
MX host) and `crates/rustpost/src/sts.rs` (the HTTPS request).

This covers sending. Publishing a policy for the domains hosted here is
not built; section 7 says what an administrator can do by hand.

Sources (no other mail server's source code was read): RFC 8461, RFC 7672
(DANE for SMTP) and RFC 7435 (opportunistic security).

---

## 1. What MTA-STS gives

Without a policy, outgoing TLS is opportunistic: STARTTLS when offered,
the certificate checked and traced but not enforced
(`crates/rp-queue/src/tls.rs`). Someone on the path can strip STARTTLS,
present any certificate, or answer the MX lookup with a host of their own.

DANE closes that for domains with DNSSEC ([dane.md](dane.md)). Most
domains do not sign their zone, and MTA-STS is what they use instead,
Gmail and Outlook.com among them. The domain says two things over a
channel an attacker on the SMTP path does not control, HTTPS with a web
PKI certificate:

- which MX host names are genuine, and
- that those hosts speak TLS with a certificate valid for their name.

It is weaker than DANE in one way: the policy has to be learned before it
protects. An attacker who blocks the first lookup of a domain's policy
gets opportunistic TLS for that domain. Once a policy is held, blocking
DNS or HTTPS no longer switches it off (section 3).

## 2. The two halves of a policy

**The record.** `_mta-sts.<domain> TXT "v=STSv1; id=<id>"` says that a
policy exists and which version of it is current. The domain uses
MTA-STS only when exactly one TXT record at that name starts with
`v=STSv1;` and it has an `id` of 1 to 32 letters and digits. Anything
else, two such records included, reads as "no MTA-STS". Records that do
not start with `v=STSv1` and a `;`, a bare `v=STSv1` among them, are left
out before counting.

**The file.** `https://mta-sts.<domain>/.well-known/mta-sts.txt`:

```
version: STSv1
mode: enforce
mx: mail.example.com
mx: *.example.net
max_age: 604800
```

| Key | Meaning |
|---|---|
| `version` | must be `STSv1` |
| `mode` | `enforce`, `testing` or `none` |
| `mx` | an MX host name, or `*.` and a name: any host with exactly one more label on the left. One or more, except in mode `none` |
| `max_age` | seconds the policy may be used, counted from when the fetch completed; values above 31,557,600 (about a year) count as that |

Lines end in CRLF or LF. Unknown keys are skipped; of a repeated key
other than `mx`, the first counts. A file that breaks any of this is not
a policy.

The request (RFC 8461, section 3.3):

- HTTPS only, to port 443, with a certificate valid for
  `mta-sts.<domain>` under the web roots built into the binary.
- No redirect is followed. Only a `200` answer of type `text/plain` is a
  policy.
- At most 64 KiB are read, within 8 seconds.
- The same SSRF rules as key lookups (`crates/rp-crypto/src/fetch.rs`):
  the destination domain is whatever a user wrote after the `@`, so
  loopback, private and reserved addresses are never fetched from, and
  one host gets at most 20 requests a minute from a node.

## 3. Learning and keeping policies

The queue asks for a domain's policy before each delivery round to it.
The answer comes from memory when the domain's TXT record was looked up
in the last five minutes and nothing below is due. Otherwise the record
is looked up:

| Record now | Policy held (not expired) | What happens |
|---|---|---|
| none, or the lookup failed | no | no MTA-STS for this domain |
| none, or the lookup failed | yes, in the first half of its life | the held policy stays in force |
| an id | yes, same id, in the first half of its life | the held policy stays in force |
| any of the above | yes, in the second half of its life | the file is fetched again |
| an id | no, or another id | the file is fetched |

The refresh in the second half of a policy's life (RFC 8461, section
10.2) does not depend on the record: someone who blocks DNS for a moment
when a policy runs out would otherwise get opportunistic TLS back. A
policy that does run out is asked for again at once, whatever the five
minutes say, and so is one whose refresh came due and has not been
tried yet, so a policy shorter than five minutes is refreshed in time
too. Both wait, though, while a fetch failed less than five minutes ago:
a policy whose refresh failed then lapses until that time is over, even
if its host is back sooner. A fetch given up before it finished, because
the delivery that asked ran out of time, counts as failed.

Two cases get no refresh before they run out. A policy with `max_age` 0
or 1 is never refreshed: its halfway point is when it arrived, and
refreshing it would mean a fetch per message. And once a policy has run
out, nothing is held to refresh by: renewing it needs the record to
announce an id, so with DNS failing at that moment the domain has no
policy until the record can be read again.

When the file is fetched:

| Fetch | What happens |
|---|---|
| a valid policy | it replaces what was held, and lasts `max_age` from when it arrived; it applies to the message that fetched it even with `max_age: 0` (RFC 8461, section 5.1) |
| fails, or not a valid policy | a held policy stays in force until it expires; without one, no MTA-STS |

A held policy only ends by expiring or by being replaced with a valid
new one. That is the point of the design: once learned, removing the
record, breaking DNS or blocking the policy host does not bring back
plaintext. A domain that wants to stop publishes a policy with
`mode: none` first.

A failed fetch is not repeated for five minutes, neither for the refresh
halfway through a held policy's life nor when the policy runs out in the
meantime (RFC 8461, section 3.3). A domain with a record and a broken
policy host costs one request per interval, not one per message.

Deliveries to one domain can ask at the same time. Only one of them goes
to the network; the others use the live policy if there is one, and
otherwise wait for its answer. A slow or hanging policy host therefore
costs one request, not one per message waiting. Should two lookups still
overlap, the policy whose request went out later is kept, and a lookup
that fetched nothing never displaces a live policy another one stored
meanwhile. A fetched policy replaces the held one even when it is over
at once (`max_age: 0`).

**Limits.**

- Policies are held in memory, per node. A restart forgets them, and the
  next message to a domain learns its policy again; until then that
  domain is in the "first lookup" position of section 1. Storing them in
  the database would close that and is not built.
- Policies are only looked at when there is mail for the domain. One
  that gets mail less often than half its `max_age` is not refreshed in
  time and is learned anew.
- A domain that removes its record but keeps serving the file keeps its
  policy here, through the refresh. `mode: none` is the way out.
- The record lookup is not DNSSEC-validated; RFC 8461 does not ask for it.
- Ages are measured with the system clock. A clock stepped backwards
  makes held policies last longer and rechecks come later.
- TLS-RPT (RFC 8460) reports are not sent.

## 4. The decision per MX host

A policy in mode `none` is the same as no policy. Otherwise, for each MX
host in preference order:

| DANE says ([dane.md](dane.md) 3) | Policy | The host gets |
|---|---|---|
| TLSA records apply | any | what DANE says; the policy is not consulted |
| does not apply | `enforce`, host named | STARTTLS required, certificate valid for the host name under the web PKI |
| does not apply | `enforce`, host not named | nothing: the host is skipped |
| does not apply | `testing` | opportunistic TLS, as without a policy |
| does not apply | none | opportunistic TLS |

DANE comes first because RFC 8461 (section 2) says a policy must not
override a failing DANE validation, and because a host DANE covers was
named by a DNSSEC-signed MX record, which is what the policy's `mx` list
stands in for.

Under `enforce`, a host that offers no STARTTLS, fails the handshake or
presents a certificate that is expired, from an unknown issuer or for
another name is skipped like one that does not answer. When no host takes
the message it waits for the next attempt (`4.7.5`, or `4.7.10` without
STARTTLS) and bounces after the usual five days. While an enforced policy
is held, mail is never sent in plaintext, and never to a host the policy
does not name unless DANE covers that host (the first row of the table).
Each attempt asks for the policy again. A corrected policy is picked up
promptly only when the domain also changes the id in its record: then the
first attempt made five minutes or more after the last look at the record
fetches it, if the fetch succeeds, and the retry schedule decides when
that attempt is. A file changed under the same id is only fetched by the
refresh in the second half of the held policy's life (section 3).

Under `testing`, the log says what enforcing would have refused
(`MTA-STS (testing)`, at `info`): an MX host the policy does not name, or
a certificate that did not verify.

A smarthost takes the mail whatever the destination's policy says: the
relay delivers, and the policy is its business.

## 5. Tracing

The `attempt` event's `tlsPolicy` ([dane.md](dane.md) 4) is `required`
for a host an enforced policy let through, `mta-sts-testing` under a
testing policy, and `mta-sts-fail: <why>` when the policy ruled the last
host out (not named, no STARTTLS or STARTTLS refused other than with
`421`, data after the STARTTLS reply, a TLS handshake that fails in TLS
itself, such as a certificate that does not verify). A host that fails
for another reason (a timeout, the TLS handshake's included, a dropped
connection, a `421` greeting or a `421` to STARTTLS) keeps `required`.
The note on the reply of a delivery says `(MTA-STS)` or `(MTA-STS,
testing)`.

## 6. Configuration

```toml
[outbound]
mta_sts = true              # default
```

`false` ignores every policy. The policy host is looked up with the
resolver of `[outbound] nameservers`, or the system's.

## 7. Policies for the domains hosted here

Not built. By hand, for `example.org` with mail on `mail.example.org`:

1. Serve a file like the one in section 2, with `mode: testing` and
   `mx: mail.example.org`, from any web server at
   `https://mta-sts.example.org/.well-known/mta-sts.txt`, with a
   certificate for that name.
2. Only then publish `_mta-sts.example.org TXT "v=STSv1; id=20261204"`.
3. Once senders report no failures, change the file to `mode: enforce`
   and change the id in the record. The id changes whenever the file
   does.

## 8. Tests, and what is unverified

Tested:

- Record and file parsing, MX patterns, and the tables of section 3 with
  a scripted DNS and policy host (`crates/rp-queue/src/sts.rs`, unit
  tests): a record removed, DNS failing, a new id whose file cannot be
  fetched or is not a policy, expiry and renewal at once, the refresh
  halfway with and without DNS, overlapping lookups sharing one trip to
  the network, a slow fetch and a policy that runs out during a failed
  refresh, one failed fetch per interval, `max_age: 0`, mode `none`.
- Randomized runs of the cache (same file, `random_*`): hundreds of
  seeds of overlapping lookups with random delays, version changes, and
  DNS and policy-host failures, checking at every answer that the policy
  from the latest fetch is in force until its time is up and nothing
  longer; that a policy is refreshed in time while mail keeps coming, so
  an outage at a random moment finds it at most about half a lifetime
  old; and that a dead policy host is not asked once per message.
- The table of section 4 with the fake MX (`crates/rp-queue/tests/sts.rs`):
  a named host with a valid certificate; a certificate from an unknown
  issuer and one for another name; no STARTTLS; an MX host the policy
  does not name, alone and ahead of a named one; a testing policy.
- The request: a redirect is the answer and is not followed
  (`crates/rp-crypto/src/fetch/tests.rs`); only a `text/plain` 200 is a
  policy (`crates/rustpost/src/sts.rs`).

Unverified, and how to check:

- **(unverified)** Policies of real domains over real HTTPS. Check: on
  the test host, send to a Gmail and an Outlook.com address; the log
  must say `MTA-STS policy fetched` with `mode=Enforce` for `gmail.com`
  and `outlook.com`, and the tracking center must show `required` with a
  verified certificate on the attempt.
- **(unverified)** That the binary's HTTPS request and the queue work
  together: the pieces are tested on their own, not the server end to
  end, because the request only goes to port 443 of public addresses.
