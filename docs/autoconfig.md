# Mail client autoconfiguration

A user types an email address and a password; the client asks the server
which hosts, ports and TLS modes to use. RustPost answers three protocols:
Microsoft Autodiscover v1 (POX XML), Autodiscover v2 (JSON) and Mozilla
autoconfig. All of them are served by the HTTPS listener (`[http]`), from
`crates/rp-http/src/autoconfig.rs`.

Statements marked **(unverified)** were not confirmed with a real client.
Section 8 lists them with how to check each.

Sources (no server source code was read):

- [MS-OXDSCLI] *Autodiscover Publishing and Lookup Protocol*, v24.1
  (2025-08-19): request (2.2.3), response elements (2.2.4), error codes
  (2.2.4.1.1.3.2), examples (4.5) and the XSDs (6).
- [MS-ASCMD] *Exchange ActiveSync: Command Reference*, section 4.2: the
  mobilesync request and its framework error.
- Microsoft Learn, "POX Autodiscover request/response for Exchange"; the
  support article KB 4515274 and the troubleshooting article "Actionable
  messages render incorrectly" for the v2 JSON shape; a Microsoft Q&A thread
  quoting an Exchange 2016 error body for the v2 error shape.
- Mozilla wiki, *Thunderbird:Autoconfiguration:ConfigFileFormat* (format 1.1)
  and `draft-ietf-mailmaint-autoconfig-07` (November 2026) for the URLs.

---

## 1. What is announced

One set of settings, the same for every hosted domain:

| Service | Announced when | Host | Port (default) | TLS |
|---|---|---|---|---|
| IMAP | `[imap] tls_listen` is set | `hostname` | `imaps_port` (993) | implicit |
| IMAP | `[imap] listen` is set | `hostname` | `imap_port` (143) | STARTTLS |
| SMTP submission | `[submission] tls_listen` is set | `hostname` | `submissions_port` (465) | implicit |
| SMTP submission | `[submission] listen` is set | `hostname` | `submission_port` (587) | STARTTLS |
| CalDAV | `[calendar] enabled` | `hostname` | `https_port` (443) | HTTPS, `/dav/` |
| CardDAV | `[contacts] enabled` | `hostname` | `https_port` (443) | HTTPS, `/dav/` |

The order of the table is the order of preference (RFC 8314: implicit TLS
first). The username is always the full email address and the password is
sent in the clear inside TLS (SASL PLAIN or LOGIN; no SPA/NTLM).

Ports are the public ones, not the bound ones: behind a NAT or with
`deploy/compose.yaml` the server binds 1993 or 1465 and the outside sees
993 and 465. So the announced port is the standard one unless the
`[autoconfig]` section says otherwise. Without a `[tls]` section nothing is
served (no login works without TLS anyway).

```toml
[autoconfig]
enabled = true            # default
# imaps_port = 993        # public ports, if not the standard ones
# imap_port = 143
# submissions_port = 465
# submission_port = 587
# https_port = 443
# autodiscover_host = "mail.example.org"   # see 3.
```

## 2. Autodiscover v1 (POX)

`POST /autodiscover/autodiscover.xml`, path matched without regard to case
(Outlook and phones send `/Autodiscover/Autodiscover.xml`). `GET` is
answered with error 600, since it carries no request. The body is limited
to 16 KiB, parsed by `rp_dav::xml` (no DTD, so no entity expansion; bounded
depth). Elements are matched by local name inside the request namespace;
`http://` and `https://` spellings of the schema URIs are both accepted.

Request:

```xml
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress>jorge@rustpost.org</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>
```

Answer for a hosted domain (`200`, `text/xml; charset=utf-8`). One IMAP and
one SMTP block: the first of each in the table above. `Encryption`
overrides `SSL` (2.2.4.1.1.2.6.22): `SSL` means implicit TLS, `TLS` means
STARTTLS.

```xml
<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <User>
      <DisplayName>jorge@rustpost.org</DisplayName>
      <AutoDiscoverSMTPAddress>jorge@rustpost.org</AutoDiscoverSMTPAddress>
    </User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <MicrosoftOnline>False</MicrosoftOnline>
      <ConsumerMailbox>False</ConsumerMailbox>
      <Protocol>
        <Type>IMAP</Type>
        <Server>mail.rustpost.org</Server>
        <Port>993</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>jorge@rustpost.org</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>mail.rustpost.org</Server>
        <Port>465</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>jorge@rustpost.org</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
```

[MS-OXDSCLI] says Exchange returns `AuthRequired` only for POP3 and that
its default is `on`; we send it for SMTP too, where it is what Outlook's
"outgoing server requires authentication" box means **(unverified)**.

Errors, all `200` like Exchange's, in the error schema of 6.3:

| Case | Code | Message |
|---|---|---|
| Body not XML, no `Request`, no or malformed `EMailAddress` | 600 | Invalid Request |
| `AcceptableResponseSchema` other than outlook 2006a / mobilesync | 601 | Unsupported response schema |
| Domain not hosted here, or only `LegacyDN` | 500 | The email address cannot be found. |

```xml
<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response>
    <Error Time="17:40:40.6157343" Id="2787047870">
      <ErrorCode>500</ErrorCode>
      <Message>The email address cannot be found.</Message>
      <DebugData />
    </Error>
  </Response>
</Autodiscover>
```

`Time` is the UTC time of day; `Id` is the first four bytes of the SHA-256
of the server name (6.3 types them `xs:time` and `xs:unsignedInt`).

**Mailbox existence is not revealed.** Any address in a hosted domain gets
settings, whether or not the mailbox exists. Only whether the domain is
hosted shows, and that is public through MX anyway. Error 500 for a foreign
domain is what [MS-OXDSCLI] defines for "cannot determine how to provide
configuration information".

**ActiveSync.** A request in the mobilesync namespace or asking for
`.../mobilesync/responseschema/2006` gets the framework error of
[MS-ASCMD] 4.2.5 with code 601 (no provider for that schema), in the
mobilesync response namespace, so the device falls back to IMAP
**(unverified)**.

## 3. Autodiscover v2 (JSON)

`GET /autodiscover/autodiscover.json?Email=jorge@rustpost.org&Protocol=AutodiscoverV1`
and `GET /autodiscover/autodiscover.json/v1.0/jorge@rustpost.org?Protocol=AutodiscoverV1`,
path and parameter names without regard to case.

```json
{"Protocol":"AutodiscoverV1","Url":"https://mail.rustpost.org/autodiscover/autodiscover.xml"}
```

The host in `Url` is, in this order: `autodiscover_host` if configured;
`autodiscover.<domain>` if the TLS certificate names it (exactly or by a
`*.<domain>` wildcard), which is what Microsoft's own example uses
(KB 4515274); otherwise `hostname`, which is always on the certificate. A
client that follows `Url` to a name missing from the certificate fails,
which is why the default does not assume `autodiscover.<domain>`.
`https_port` other than 443 is added to it.

Errors carry Exchange's `{"ErrorCode": …, "ErrorMessage": …}` shape. The
codes and statuses are ours: Microsoft publishes the shape but not a list
**(unverified against Exchange Online)**.

| Case | Status | ErrorCode |
|---|---|---|
| `Protocol` other than AutodiscoverV1 (ActiveSync, Ews, Rest, …) | 404 | `ProtocolNotSupported` |
| `Protocol` missing | 400 | `InvalidProtocol` |
| `Email` missing or malformed | 400 | `InvalidUser` |
| Domain not hosted here | 404 | `UserNotFound` |

No input is echoed in an error.

## 4. Mozilla autoconfig

`GET` (and `HEAD`) on `/mail/config-v1.1.xml`,
`/.well-known/autoconfig/mail/config-v1.1.xml` and the draft's
`/.well-known/client-autoconfig.xml`, with an optional `emailaddress`.
The domain comes from `emailaddress`; without it, from `Host`: the name
itself, or with `autoconfig.` or `autodiscover.` removed, whichever is
hosted. Not hosted: `404`. Malformed `emailaddress`: `400`.

The document is format 1.1 (the draft's 1.2 renames `addressBook` and
`serverURL`; clients must accept 1.1). It names only the domain, never the
address: the username is the client's `%EMAILADDRESS%` placeholder.
`text/xml; charset=utf-8`.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="rustpost.org">
    <domain>rustpost.org</domain>
    <displayName>rustpost.org</displayName>
    <displayShortName>rustpost.org</displayShortName>
    <incomingServer type="imap">
      <hostname>mail.rustpost.org</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <incomingServer type="imap">… 143, STARTTLS …</incomingServer>
    <outgoingServer type="smtp">… 465, SSL …</outgoingServer>
    <outgoingServer type="smtp">… 587, STARTTLS …</outgoingServer>
  </emailProvider>
  <addressBook type="carddav">
    <username>%EMAILADDRESS%</username>
    <authentication>http-basic</authentication>
    <serverURL>https://mail.rustpost.org/dav/</serverURL>
  </addressBook>
  <calendar type="caldav">
    <username>%EMAILADDRESS%</username>
    <authentication>http-basic</authentication>
    <serverURL>https://mail.rustpost.org/dav/</serverURL>
  </calendar>
</clientConfig>
```

`addressBook` and `calendar` are children of `clientConfig`, as both the
wiki and the draft place them. Whether Thunderbird reads them or keeps
using RFC 6764 discovery is **(unverified)**.

## 5. Apple configuration profile

Apple Mail, Calendar and Contacts use none of the protocols above. A
signed-in webmail user can download `GET /api/autoconfig/apple.mobileconfig`
(session cookie, like the rest of `/api/`; `401` without one, `404` when
autoconfiguration is off): a profile,
`application/x-apple-aspen-config`, `Content-Disposition: attachment;
filename="<domain>.mobileconfig"`, `no-store`. Keys are from Apple's Device
Management reference (TopLevel, Mail, CalDAV, CardDAV):

- `com.apple.mail.managed`: `EmailTypeIMAP`, the preferred IMAP and SMTP
  endpoint of section 1, `UseSSL` true for both, the address as both
  usernames, `EmailAuthPassword`, `OutgoingPasswordSameAsIncomingPassword`.
- `com.apple.caldav.account` and `com.apple.carddav.account` (when
  calendars and contacts are on): `hostname`, `https_port`, SSL, the
  address, and `https://<hostname>/dav/` as the principal URL, from which
  the device discovers the principal (RFC 6764).

The same profile is served **without a session** at
`GET /mail/apple.mobileconfig?emailaddress=<address>&name=<name>` (also
`HEAD`), so that a phone can fetch it after scanning the QR code that the
webmail shows in Settings. `Me` carries the full link as `appleProfileUrl`
([web-api.md](web-api.md)), on `hostname` and `https_port`. The answer depends
only on the request and the hosted domains:

- It holds the announced servers, which the protocols above already give to
  anyone, and the address and name the link itself carries. It never reads
  the account, so an address without an account gets a profile too, and the
  link has no token and does not expire.
- `400` when the address is missing or malformed, `404` when the server does
  not host its domain. `name` is optional: control characters are dropped and
  it is cut to 64 characters.
- It counts towards the request limit of section 7. Its query is not logged,
  because it holds a person's name.

No password is included; the device asks for it while installing. The
`PayloadUUID`s and `PayloadIdentifier`s are derived from the server name and
the address, so a profile downloaded again replaces the installed one, within
what Apple allows for signed profiles (below), and the profiles of two
accounts are installed side by side **(unverified: whether `UseSSL` with a
STARTTLS-only port works, and whether the `/dav/` principal URL is
followed)**.

### Signature

The profile is signed with the certificate the HTTPS and mail listeners
serve, so that the device can show who it comes from: a CMS `SignedData`
(RFC 5652) that holds the profile and the served chain, made by
`crates/rp-net/src/cms.rs`. There is nothing to configure, and a renewed
certificate signs from the moment it is served. The key kinds are ECDSA
P-256 and P-384 and RSA.

The profile is sent **unsigned**, and installs all the same, when:

- the certificate is self-signed, since no device trusts it;
- the certificate has expired or is not valid yet;
- the key is of another kind, or signing fails (a warning is logged).

`Me` says which of the two it is as `appleProfileSigned`. With a
certificate from a private authority the profile is signed, but a device
shows it as verified only if it trusts that authority.

**Installing again.** Apple's Device Management documentation says that a
device rejects the replacement of a signed profile unless the replacement is
signed with the same identity. Every renewal makes a new certificate, so a
profile downloaded after one may be refused until the user removes the
installed one, which also removes its accounts from the device; the mail
stays on the server. Installed profiles keep working through renewals: only
installing again is affected.

**(unverified)** on a real device: whether "the same identity" means the
certificate, its key or its issuer; that iOS and macOS show a profile signed
with a Let's Encrypt certificate as "Verified", and what they show for an
installed profile once the certificate that signed it has expired.

A `HEAD` answer has no `Content-Length`: the size of an ECDSA signature
varies.

## 6. Hosts and transport

Every route answers on any `Host` the server receives: the mail host,
`autodiscover.<domain>`, `autoconfig.<domain>` or the bare domain, for every
hosted domain. The admin console's DNS check lists the CNAMEs and the
`_autodiscover._tcp`, `_imaps._tcp` and `_submissions._tcp` SRV records.
For the CNAMEs to work over HTTPS the certificate must name them; otherwise
clients reach the settings through the mail host (SRV, v2's `Url`, or the
user typing it).

RustPost serves no plain HTTP on port 80, so the old unauthenticated
`http://autodiscover.<domain>/` redirect (Outlook) and URL 1.4 of the draft
(`http://autoconfig.<domain>/`) are not answered. Clients use HTTPS.

## 7. Security

- No authentication: none of the three protocols uses it for this step,
  and the answers hold nothing secret. The same goes for the Apple profile
  by link (section 5).
- The Apple profile by link lets anyone have the TLS key sign a profile, at
  about the CPU cost of a TLS handshake and within the limit below. The key signs only
  CMS signed attributes, in which the profile appears as a digest behind a
  fixed prefix, so the signature cannot stand for a TLS one. What gets signed
  always names this server's hosts; only the address (of a hosted domain) and
  the display name come from the link.
- Limited per client network like WKD (`/64` for IPv6), 120 requests per
  minute; over it, `429` with `Retry-After: 60`.
- Request bodies over 16 KiB: `413`. Only POST v1 reads a body.
- Every value written into XML is escaped; the request values echoed are
  the email address, only after it passed validation (ASCII, `local@domain`,
  at most 254 octets, no XML or header specials), and the `name` of the Apple
  profile, cleaned as section 5 says. JSON is written by `serde_json`.
- Answers that contain an address are `Cache-Control: no-store`.
- No CORS headers: browsers have no use for these endpoints.

## 8. Client matrix

| Client | Path it takes | Status |
|---|---|---|
| Thunderbird (desktop) | Mozilla autoconfig at `autoconfig.<domain>` then the well-known path | **(unverified)** |
| Thunderbird for Android / K-9, FairEmail, Evolution, KMail | Mozilla autoconfig | **(unverified)** |
| Outlook classic (Windows) | v1 POX at `<domain>`, `autodiscover.<domain>`, then SRV | **(unverified)** |
| New Outlook (Windows), Outlook for Mac | Microsoft's cloud service, which may call v2 and v1 here | **(unverified)** |
| Outlook iOS / Android | Microsoft's cloud "autodetect" service; may use v2/v1 | **(unverified)** |
| Apple Mail (macOS, iOS) | none of these; guesses hosts, or the profile of section 5 | **(unverified)** |

How to check: Microsoft Remote Connectivity Analyzer
(<https://testconnectivity.microsoft.com>, "Outlook Autodiscover") for v1;
`curl` the v2 URL; Thunderbird's "Add mail account" with
`mailnews.auto_config` logging (Error Console) for autoconfig; on each
mobile client, add the account and read which hosts and ports it filled in.
For the profile, open it on an iPhone or a Mac (Settings → Profile
Downloaded; System Settings → Profiles) and check the three accounts.
To see what a client or Microsoft's service actually requests, run the
server with `RUST_LOG=info,rp_http=debug`: every request is logged with its
method, path, status and time, and for these routes the query string too
(README, "Logging and client troubleshooting").
`interop/autoconfig.py` checks every route against a running server and
then logs in to IMAP, submission and DAV with exactly the announced
settings.
