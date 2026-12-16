# Running Rspamd next to RustPost

RustPost filters mail on its own: the content filter engine
([spam-engine.md](spam-engine.md)) needs nothing else. Rspamd is optional.
Add it when you want its rules, its fuzzy hashes or its reputation data
next to the built-in analyzers, or when you are moving from a setup that
already uses it. In `native` mode, the default, RustPost never contacts
Rspamd.

## Security first

- **Rspamd sees every message in full**: headers, body, attachments, the
  sender's address and IP, the recipients. Run it on a host you trust as
  much as the mail server itself, ideally the same host or the same private
  network.
- Never expose Rspamd's ports to the Internet. Publish them on 127.0.0.1 or
  keep them on a private network.
- Set a controller password. RustPost sends it in the `Password` header
  for learning and for the health check. It never shows it back: the
  settings API answers `"********"`. When you change `url` or
  `controllerUrl`, type the password again: a saved password is only ever
  sent to the hosts it was saved for.
- Rspamd speaks plain HTTP. If it runs on another host, put it behind a
  TLS reverse proxy and give RustPost an `https://` URL. `insecureTls`
  accepts a certificate that does not verify (a self-signed proxy on a
  private network); prefer a certificate your server trusts.
- RustPost never follows redirects and never uses a proxy for Rspamd, so
  the message goes to the URL you configured and nowhere else. Errors and
  logs name the host and port only.

## Docker Compose

Rspamd keeps its statistics (Bayes, history) in Redis. A minimal setup
next to RustPost:

```yaml
services:
  rspamd:
    image: rspamd/rspamd:3.13   # pin by digest in production
    restart: unless-stopped
    depends_on: [redis]
    ports:
      - "127.0.0.1:11333:11333"   # worker: checks messages
      - "127.0.0.1:11334:11334"   # controller: learning, statistics, web UI
    volumes:
      - ./rspamd/local.d:/etc/rspamd/local.d:ro
      - rspamd-data:/var/lib/rspamd
  redis:
    image: redis:7-alpine
    restart: unless-stopped
    volumes:
      - redis-data:/data
volumes:
  rspamd-data:
  redis-data:
```

`rspamd/local.d/redis.conf`:

```
servers = "redis:6379";
```

`rspamd/local.d/worker-controller.inc`, with a hash from
`docker compose run --rm rspamd rspamadm pw -p 'your password'`:

```
password = "$2$...";
enable_password = "$2$...";
```

If RustPost itself runs in Compose, put both services on its network and
use `http://rspamd:11333` instead of publishing the ports.

`interop/rspamd.py` starts the same pair with pinned images and runs the
client's tests against it; it is a working example of this configuration.

## Settings

The `rspamd` section of the engine settings (console: Content filter →
Rspamd; API: `PUT /api/admin/antispam/engine/settings`):

| Field | Default | Meaning |
|---|---|---|
| `url` | `http://127.0.0.1:11333` | The worker. |
| `controllerUrl` | `http://127.0.0.1:11334` | The controller, for learning. |
| `password` | empty | Sent as `Password`. |
| `timeoutMs` | 5000 | Per request, but always a little shorter than the engine's `limits.analyzerTimeoutMs` (3000 by default, so 2800 in effect): raise both for a slow Rspamd. |
| `failurePolicy` | `native` | When Rspamd fails, times out or the breaker is open: `native` (use the native score), `accept` (no content score), `tempfail` (451, the sender retries). |
| `breaker.failures` | 5 | Consecutive failures that open the circuit breaker. |
| `breaker.openSeconds` | 30 | How long an open breaker skips Rspamd before one probe. |
| `weight` | 1.0 | Multiplies Rspamd's score (`rspamd` and `shadow` modes) or each symbol's (`hybrid`). |
| `suppress` | SPF, DKIM, DMARC, ARC, RBL, Bayes symbols | Symbols dropped in `hybrid` mode because a native check covers them; `*` matches any run of characters. |
| `learn` | false | Send explicit user feedback and administrator training to Rspamd's `learnspam`/`learnham`. Needs `controllerUrl`. |
| `insecureTls` | false | Accept a certificate that does not verify. |

The console's **Test connection** button (`POST
/api/admin/antispam/engine/rspamd/test`) pings the worker and, when
learning is on or a password is set, the controller, with what you typed,
before you save.

## Which mode

| Mode | What decides | When to use |
|---|---|---|
| `native` | The built-in engine only. Rspamd is never contacted. | Default. |
| `shadow` | `primary` (native or rspamd) decides; the other is computed and recorded. Messages where they would disagree are listed under Disagreements. | Evaluating Rspamd, or the native engine, on your real mail without risk. |
| `hybrid` | Both: Rspamd's symbols become signals in the `rspamd` category (capped at +15/−10) next to the native ones. | Most installations that want Rspamd: the native authentication and Bayes stay, Rspamd adds its rules. |
| `rspamd` | Rspamd's score replaces the native content score. | Moving from an Rspamd setup; you trust its tuning. |

In every mode the authentication policy (DMARC reject and quarantine,
allowed and blocked senders, blocklist actions) still applies, and content
alone never refuses a message unless `contentReject` is on.

**Evaluating with shadow mode.** Set `mode: shadow`, `primary: native`,
and let it run for a week or two. The trace of each message shows both
scores; `GET /api/admin/antispam/engine/disagreements` lists the messages
where Rspamd would have delivered differently. When the disagreements are
the ones you want Rspamd to win, switch to `hybrid` (or `rspamd`).

## When Rspamd is down

Each delivery asks a circuit breaker first. After `breaker.failures`
consecutive failures (no connection, no answer in time, HTTP 5xx; a
message Rspamd refuses or answers oddly does not count) it stops sending
messages to Rspamd for
`breaker.openSeconds`, then lets one probe through; the probe's answer
closes it again or keeps it open for another period. Meanwhile each
message gets the failure policy, so mail keeps flowing (`native`, `accept`)
or is deferred (`tempfail`). `rustpost_spam_rspamd_breaker_state` is 0
closed, 1 half-open, 2 open; `rustpost_spam_analyzer_failures_total
{analyzer="rspamd"}` counts errors and timeouts.

## Learning

With `learn` on, the same explicit feedback that trains the native
classifiers (a user moving mail into or out of Junk, administrator
training) is sent to Rspamd's controller. A message Rspamd already learned
with the same label counts as done; one learned with the other label is
relearned. Rspamd learns into its own Redis statistics, shared by every
user: unlike the native Bayes it has no per-user or per-domain scope.
Console tests never train anything.
