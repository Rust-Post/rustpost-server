# Sizing: memory of a node under load

How much memory one RustPost process takes, measured with real clients
over SMTP, IMAP and JMAP, and what to give a pod. The figures are for the
mail server process with the content filter at its defaults (every native
analyzer, no local models). PostgreSQL is a separate process, sized in
section 6. The local models are in section 7.

Two known issues decide most of the numbers. Read section 4 (password
hashing) and section 5 (large messages) before choosing a limit.

Sizes are in MB of 1,048,576 bytes (the kernel's KiB / 1024).

---

## 1. Summary

- **Idle:** about 37 MB RSS on Linux. Only 11–12 MB of it is memory the
  process allocated. The rest is pages of the binary itself, which the
  kernel can drop and read again.
- **Mail flow only:** 46–47 MB at the highest, while 8 SMTP clients
  delivered 800 messages through every native analyzer. With 500 accounts
  in 50 domains it was the same.
- **Logins** cost far more. Each password check (Argon2) takes a 19 MiB
  buffer. With the default Linux allocator (glibc) these buffers are not
  given back to the system. After 100 to 300 logins the process still
  held 93–304 MB, and kept it. One environment variable fixes this
  (section 4).
- **Large messages:** about 80–100 MB per message near the 25 MiB limit,
  for as long as it is being received, checked and stored. No setting
  limits how many are handled at once (section 5).

Pod limits for 2 CPUs. They cover the scenarios measured here with some
headroom. They are not upper bounds: neither issue has a bound you can set.

| Workload (2 CPUs) | Default image | With `GLIBC_TUNABLES` (section 4) |
|---|---|---|
| Mail flow and a few logins, messages of a few MB | 512 MiB: logins alone held up to 306 MB | 256 MiB: highest 99 MB, plus 100 MB for one message near 25 MiB |
| Mixed: 200 IMAP IDLE, 50 webmail sessions, an SMTP stream, one 14–24 MB message every 15 s (scenario 6) | 1 GiB: peak 707 MB, 636 MB still held after | 384 MiB: peak 222 MB, 108 MB after |
| Bursts of 8 messages near 25 MiB at once | 1.5 GiB: peak 757 MB without logins; logins can keep about 270 MB more | 1 GiB: peak 687 MB, 38 MB after |

For the memory **request**, use what stays after load. With the default
image that is most of the peak (595–636 MB after the burst and mixed
runs). With the setting, 40–110 MB.

On more CPUs, more passwords are hashed at once: one per CPU the process
may use, 19 MiB each. With the default allocator, what is kept is bounded
only by the number of glibc arenas, which follows the node's CPUs, not the
pod's CPU limit (section 4). The one run with 4 CPUs stayed within the
range of the 2-CPU runs.

A pod's memory limit also counts the page cache of the files it writes
(message bodies on the filesystem). The kernel reclaims that cache before
it kills the pod, so the RSS figures here are what decides an
out-of-memory kill.

## 2. How it was measured

`interop/memory.py` (standard library only, reusing `interop/e2e.py`'s
harness) starts the server and drives it, one scenario at a time. Each
scenario runs on a fresh server process. The database keeps its data
from one scenario to the next, so the mailboxes grow through the run.

1. **idle:** 1 domain and 10 accounts, nothing connected, 40 s.
2. **smtp:** 8 SMTP clients (STARTTLS, one session per message) deliver
   800 generated messages (a few KB, plain, HTML and promotional) through
   the content filter. **seed:** then 8 IMAP clients APPEND 4,200 more,
   for 5,000 in the 10 INBOXes (1,000 in each of two).
3. **imap:** 200 IMAPS connections in IDLE (logged in 20 at a time). Four
   readers FETCH and SEARCH the two largest INBOXes. One delivery a second
   wakes the IDLE connections. 60 s.
4. **jmap:** 50 webmail sessions (cookie login, keep-alive HTTPS), each
   running Email/query and Email/get on a page of 50 in a loop, 60 s.
5. **large:** 20 SMTP deliveries of messages with one 10–18 MB attachment
   (14–24 MB encoded), 4 at a time, through the content filter.
6. **mixed:** for 180 s at once, 200 IDLE connections, 50 webmail
   sessions, 2 IMAP readers, 4 SMTP clients without pause, and one large
   message every 15 s. Then 60 s of rest.
7. **tenants:** 539 more domains and accounts (50 domains, 500
   accounts), then scenario 2 spread over all of them.
8. **logins:** 100 IMAP logins and logouts, 20 at a time, nothing else.

The script reads the server's RSS every 200 ms. It records:

- the median of an idle window after start;
- the highest value during the load. A short spike between two samples
  is not missed: the script also takes the kernel's own high-water mark
  (`VmHWM` on Linux, the maximum resident size on macOS) and keeps the
  larger figure;
- the median 30 s after the load stopped ("after").

On Linux it also reads how much of the RSS is allocated memory
(`RssAnon`) and how much is pages of files (`RssFile`), and the names of
the threads. The number of messages the content filter decided is read
from its metrics, with a metrics token, so that no login is added to the
measurement. Scenarios without logins or large messages repeated within a
few MB from run to run. The others vary with what the allocator keeps
(sections 4 and 5), and this document gives their ranges where it has
them.

**Where.** Release builds of commit `1aa8ac1`, on one Apple M4 Pro
(14 cores, 48 GB):

- **Linux:** the aarch64 Linux build (Rust 1.99.1), run in a Debian
  trixie container (glibc 2.41, like the release image) under Docker
  Desktop. The container was limited to 2 CPUs (`docker run --cpus 2`).
  The server sees that limit: it runs 2 Tokio workers and hashes 2
  passwords at a time. No x86 machine and no Kubernetes node was
  measured.
- **macOS:** the macOS build, for comparison only.
- **PostgreSQL:** 17.12 in Docker (`shared_buffers` 128 MB,
  `max_connections` 100). Each run had its own database.

The machine was doing other work at the same time (load average 2 to 35
on 14 cores). The memory figures do not depend on that much. The message
and request rates do, and they are not given here as throughput.

## 3. Results

### Linux, 2 CPUs

Highest RSS during the load, and RSS 30 s after it, in MB. Idle was
36–37 MB before every scenario.

| Scenario | Default: peak | Default: after | `GLIBC_TUNABLES`: peak | `GLIBC_TUNABLES`: after |
|---|---|---|---|---|
| 1. idle (40 s) | 38 | 37 | 39 | 37 |
| 2. smtp: 800 messages, 8 clients | 47 | 46 | 45 | 44 |
| seed: 4,200 IMAP APPENDs, 8 clients | 196 | 195 | 78 | 43 |
| 3. imap: 200 IDLE, 4 readers | 304 | 303 | 99 | 71 |
| 4. jmap: 50 sessions | 131 | 130 | 79 | 54 |
| 5. large: 20 messages, 4 at a time | 444 | 349 | 337 | 41 |
| 6. mixed, 180 s | 707 | 636 | 222 | 108 |
| 7. tenants: 500 accounts, 800 messages | 46 | 45 | 46 | 45 |
| 8. logins: 100, 20 at a time | 306 | 304 | 77 | 39 |

At idle, 11–12 MB is allocated memory and 27 MB is pages of the binary.
During mail flow only, allocated memory rose to 17–18 MB.

With the setting, the 200 IDLE connections held about 25 MB: 61 MB with
only the connections open, against 36 MB idle. That is about 120 KB per
connection, TLS included.

In the mixed run with the setting, one IMAP reader's FETCH of 200
messages took longer than the client's 60 s timeout. That reader stopped,
and the rest of the run went on. Other work on the machine kept its load
average near 35 during that run.

### macOS, for comparison

Peak and after, in MB:

| Scenario | Peak | After |
|---|---|---|
| idle | 37 | 36 |
| smtp | 47 | 46 |
| seed | 198 | 161 |
| imap | 306 | 83 |
| jmap | 216 | 68 |
| large, 4 at a time | 689 | 688 |
| mixed | 411 | 315 |
| tenants | 48 | 47 |
| logins | 305 | 304 |

The macOS allocator also leaves freed memory counted in the RSS after
logins and large messages. This was not broken down further: the release
image runs on Linux.

The figures given before in docs/spam-engine.md (about 20 MB idle, 31 MB
peak) did not reproduce as RSS. The same build idles at 35–37 MB on both
systems.

## 4. Known issue: memory kept after password checks (glibc)

**What happens.** Every password check runs Argon2 with the default
parameters (`rp-identity`: 19 MiB of memory, 2 passes). That is every
login with a password, whatever the protocol: IMAP, SMTP AUTH, webmail,
ManageSieve, and CalDAV and CardDAV when their cache misses. One hash runs
per CPU at a time, on Tokio's blocking threads, and frees its 19 MiB when
it ends.

glibc does not give that memory back:

1. The first 19 MiB block is mapped on its own (`mmap`).
2. When it is freed, glibc raises its "map on its own" threshold to that
   size, and its trim threshold to twice that. This is its dynamic mmap
   threshold, described in `mallopt(3)`.
3. From then on, the blocks come from the arena of whichever thread runs
   the hash. A freed block stays in that arena.
4. Tokio starts and stops blocking threads as needed. Each thread may get
   a new arena, up to 8 per CPU. glibc counts the CPUs the process may be
   scheduled on, not a CPU quota such as a pod's CPU limit.

So the memory kept is about 19 MiB times the number of arenas that ever
ran a hash. It depends on thread timing, not only on the number of logins.

**Measured** on Linux with 2 CPUs. Each row is a fresh process. The
figure is the RSS 30 s after the logins.

| Allocator setting | Logins (20 at a time) | RSS after, MB |
|---|---|---|
| default | 100 | 304, 248, 172, 96 |
| default | 300 | 93 |
| default, 4 CPUs | 100 | 155 |
| `MALLOC_ARENA_MAX=1` | 100 | 190, 133, 133, 95 |
| `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=1048576` | 100 | 39 |
| `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=1048576` | 300 | 39 |
| `MALLOC_MMAP_THRESHOLD_=1048576` | 100 | 39 |

Idle was 33–37 MB in every run. With the threshold set, the peak during
the logins was 77–78 MB: 2 hashes at a time, 19 MiB each, plus the rest.
The memory went back as soon as the logins ended.

The 8 parallel APPEND clients in the seed step left 195 MB, and the 200
IDLE logins left 303 MB. Every scenario that logs in shows the same
effect.

**Workarounds.** Both set the same glibc threshold to 1 MiB. Above it,
every block is mapped on its own and returned to the system when freed:

- `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=1048576`
- `MALLOC_MMAP_THRESHOLD_=1048576` (the older spelling)

Set either in the container's environment. Setting the threshold also
turns off its dynamic adjustment, so it stays at 1 MiB. It helps large
messages too: their buffers are larger than 1 MiB (section 5).

`MALLOC_ARENA_MAX=1` is not a workaround. With one arena, the freed
blocks still stayed (95–190 MB).

**Not done yet** (each needs its own change and review):

- set the threshold in the release image;
- or call `mallopt` at start;
- or reuse one Argon2 buffer per hashing thread;
- or use another allocator.

## 5. Known issue: large messages

**What happens.** A message is held whole in memory, in more than one
copy, while it is received, checked by the content filter and stored.
This was not traced copy by copy. Two limits cannot be configured:

- the SMTP size limit, 25 MiB (`rp-smtp`);
- the number of SMTP connections, 512.

So nothing limits how much memory messages in flight can take at once.

**Measured** on Linux with 2 CPUs: 20 to 24 messages with one 10–18 MB
attachment (14–24 MB encoded), delivered over SMTP through the content
filter. Peak and RSS 30 s after, in MB. Idle was 35–37 MB.

| At a time | Default: peak | Default: after | `GLIBC_TUNABLES`: peak | `GLIBC_TUNABLES`: after |
|---|---|---|---|---|
| 1 | 216 | 146 | 138 | 39 |
| 4 | 444 | 349 | 337 and 421 (two runs) | 41 |
| 8 | 757 | 595 | 687 | 38 |

On macOS, 4 at a time peaked at 689 MB, and all of it was still counted
after.

**What it means.**

- **Cost per message.** With the setting, one message near the limit
  costs about 100 MB, and each further one at the same time costs about
  80 MB: 3–4 times its size.
- **Default image.** With the default allocator most of that memory stays
  after the messages are stored.
- **Mixed load.** With the default image, what the logins and the large
  messages leave adds up: the mixed run peaked at 707 MB and still held
  636 MB after.
- **What a limit can cover.** With the setting, a pod limit only holds if
  the number of large messages that arrive together stays below about
  (limit − 150 MB) / 100 MB. Nothing in the server enforces that today.

IMAP APPEND and JMAP upload of large messages were not measured.

## 6. PostgreSQL

Each node opens at most 32 connections to PostgreSQL, so plan for
`max_connections` of at least 32 per node plus your own sessions.

These figures were read inside the PostgreSQL container during the macOS
run, the only one connected to its database:

- **Backends:** 18–20 connected while the node was idle, and up to 32
  under load.
- **Private memory, summed over the backends:** 61–73 MB idle, 130 MB
  during scenario 2, and at most 213 MB (scenario 6). That is about
  7 MB per backend.
- **Shared buffers** come on top: `shared_buffers` (128 MB here) is shared
  by all backends.

So plan for PostgreSQL itself, per node: about 220 MB plus its shared
buffers. That excludes the cache your data needs.

## 7. Local models (with and without AI)

Everything above is without local models: the content filter's native
analyzers only. The phishing and category models are off by default.

On a node that loads both, they add 1.6–2.3 GB, measured on Apple silicon
(docs/classify.md section 7):

- 1.6–1.8 GB resident once loaded;
- a higher peak while inferences run at once.

Plan for that on each node that loads them, in addition to the figures
above.

## 8. Running it

The scenarios need PostgreSQL and a release build. A full run takes about
20 minutes, and scenarios 5 and 6 write a few hundred MB of message files
to a temporary directory.

```sh
# macOS or Linux, on the host
python3 -u interop/memory.py target/release/rustpost \
    --postgres postgres://rustpost:rustpost@127.0.0.1:55432/rp_sizing \
    --pg-container rustpost-test-pg --scenarios 1,2,3,4,5,6,7,8 --out results

# Linux build, 2 CPUs, in a container with python3 and openssl
docker run --rm --cpus 2 \
    -e GLIBC_TUNABLES=glibc.malloc.mmap_threshold=1048576 \
    -v "$PWD/interop:/interop:ro" -v /path/to/linux-build:/opt/rp:ro \
    -v "$PWD/results:/results" runner-image \
    python3 -u /interop/memory.py /opt/rp/rustpost \
    --postgres postgres://rustpost:rustpost@host.docker.internal:55432/rp_sizing \
    --scenarios 1,2,3,4,5,6,7,8 --out /results
```

- **Container run:** leave out `-e` to measure the default allocator.
  `--pg-container` only works where `docker` can be called, so the
  PostgreSQL figures come from the host run.
- **Options:** every size is one (`--help`), such as `--large-parallel`
  and `--logins`. `--quick` shrinks them all for a smoke run.
- **Output:** results are written to `results.json`, with the conditions
  of the run, and a trace per scenario in `traces/`.
