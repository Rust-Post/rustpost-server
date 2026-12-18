#!/usr/bin/env python3
"""Memory of the running binary under load (docs/sizing.md).

Starts the server with interop/e2e.py's harness and drives it with real
clients over SMTP, IMAP and JMAP, one scenario at a time. Each scenario
runs on a fresh server process (the database keeps its data), so a peak
is never carried over from the scenario before:

1. idle: start, 1 domain and 10 accounts, nothing connected.
2. smtp: concurrent SMTP clients (STARTTLS, one session per message)
   deliver generated messages through the content filter.
   Then the accounts' INBOXes are topped up over IMAP APPEND to the IMAP
   scenario's message count (measured too, as "seed").
3. imap: many IMAPS connections in IDLE, plus clients that FETCH and
   SEARCH the two largest mailboxes, plus a delivery a second that wakes
   the IDLE connections.
4. jmap: webmail sessions (cookie login, keep-alive HTTPS) that each run
   Email/query plus Email/get in a loop.
5. large: SMTP deliveries of messages with one large attachment, a few at
   a time, through the content filter.
6. mixed: 2 to 5 at once for a while, then the memory after it settles.
7. tenants: more domains and accounts, idle, then scenario 2 spread
   across every account.
8. logins (only when asked for): IMAP logins and logouts and nothing
   else, to tell the memory of password hashing from the rest.

The server's resident set size (RSS) is read with `ps -o rss=` every
200 ms. For every scenario the script prints and records: the median RSS
of an idle window after start, the highest RSS during the load, and the
median RSS after the load stopped and the server had time to settle.
With --pg-container NAME it also reads, inside that Docker container, the
memory of the PostgreSQL backends connected to the database in --postgres
(private memory summed, shared memory as the largest one seen): an
approximation, as shared buffers are counted in no single process.

The content filter runs at its defaults (native mode, every native
analyzer, no local models); the number of messages it decided is read
from the engine's metrics after each scenario.

Usage: interop/memory.py path/to/rustpost --postgres URL [--out DIR]
       [--scenarios 1,2,...] [--pg-container NAME] [--seed N] [--quick]
Sizes are options (--help); --quick shrinks them all for a smoke run.
Standard library only, like interop/e2e.py, whose harness it reuses.
"""

import argparse
import base64
import collections
import http.client
import importlib.util
import imaplib
import json
import os
import platform
import random
import re
import smtplib
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

HOST = e2e.HOST
PASSWORD = e2e.PASSWORD
METRICS_TOKEN = "memory-py-metrics"
SENDER = "eva@remote.test"  # passes SPF against the harness's name server
IDLE_SETTLE = 10   # seconds after start before the idle window
IDLE_WINDOW = 10   # seconds of the idle window
REST = 30          # seconds after a load before "settled" is read

WORDS = (
    "hola reunion proyecto factura entrega semana equipo cliente informe "
    "revision presupuesto calendario contrato pedido envio pago gracias saludos "
    "meeting project invoice delivery week team customer report review budget "
    "schedule contract order shipping payment thanks regards update attached "
    "please confirm tomorrow agenda notes draft release version server mail"
).split()
PROMO = (
    "gratis oferta exclusiva ganador premio urgente descuento limitado "
    "free exclusive offer winner prize urgent discount limited act now "
    "click here claim your reward unsubscribe best price guaranteed"
).split()


def users_of(domain, count, start=0):
    return [f"user{n:02d}@{domain}" for n in range(start, start + count)]


# --- measuring ---------------------------------------------------------------

class Sampler(threading.Thread):
    """RSS of one process every `interval` seconds, as (time, KiB): from
    /proc where there is one (Linux), which also splits it into anonymous
    memory and mapped files, otherwise from `ps -o rss=`, which takes a
    good part of the interval on a busy machine."""

    def __init__(self, pid, interval=0.2):
        super().__init__(daemon=True)
        self.pid = pid
        self.interval = interval
        self.samples = []
        self.status = {}  # the last /proc status fields read, in KiB
        self.done = threading.Event()
        self.proc = Path(f"/proc/{pid}/status")

    def read(self):
        if self.proc.parent.parent.is_dir() and Path("/proc/self/status").exists():
            try:
                fields = dict(line.split(":", 1) for line in self.proc.read_text().splitlines())
            except OSError:
                return None
            self.status = {k: int(v.split()[0]) for k, v in fields.items()
                           if k in ("VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem")}
            return self.status.get("VmRSS")
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(self.pid)],
                             capture_output=True, text=True).stdout.strip()
        return int(out) if out.isdigit() else None

    def run(self):
        while not self.done.is_set():
            kb = self.read()
            if kb:
                self.samples.append((time.time(), kb))
            self.done.wait(self.interval)

    def stop(self):
        self.done.set()
        self.join()

    def between(self, start, end):
        return [kb for t, kb in self.samples if start <= t <= end]


PG_PROBE = r"""
for d in /proc/[0-9]*; do
  c=$(tr '\0' ' ' < $d/cmdline 2>/dev/null)
  case "$c" in
    "postgres: "*" DB "*) awk '/^(VmRSS|RssAnon|RssShmem):/ {printf "%s %s ", $1, $2} END {print ""}' $d/status 2>/dev/null ;;
  esac
done
"""


class PgSampler(threading.Thread):
    """The PostgreSQL backends connected to one database, read inside a
    Docker container once a second: how many, their private memory
    (RssAnon) summed, and the most shared memory (RssShmem: the shared
    buffers a backend touched) any one of them maps."""

    def __init__(self, container, database, interval=1.0):
        super().__init__(daemon=True)
        self.container = container
        self.probe = PG_PROBE.replace("DB", database)
        self.interval = interval
        self.samples = []  # (time, backends, anon_kb, shmem_kb, rss_kb)
        self.done = threading.Event()
        self.error = None

    def run(self):
        while not self.done.is_set():
            try:
                out = subprocess.run(
                    ["docker", "exec", self.container, "sh", "-c", self.probe],
                    capture_output=True, text=True, timeout=10).stdout
            except (OSError, subprocess.TimeoutExpired) as error:
                self.error = error
                out = ""
            backends = anon = shmem = rss = 0
            for line in out.splitlines():
                fields = line.split()
                values = {fields[i].rstrip(":"): int(fields[i + 1])
                          for i in range(0, len(fields) - 1, 2)}
                if values:
                    backends += 1
                    anon += values.get("RssAnon", 0)
                    rss += values.get("VmRSS", 0)
                    shmem = max(shmem, values.get("RssShmem", 0))
            if out:
                self.samples.append((time.time(), backends, anon, shmem, rss))
            self.done.wait(self.interval)

    def stop(self):
        self.done.set()
        self.join()

    def summary(self, start, end):
        rows = [s for s in self.samples if start <= s[0] <= end]
        if not rows:
            return None
        return {
            "backends_max": max(r[1] for r in rows),
            "private_kb_max": max(r[2] for r in rows),
            "shared_kb_max": max(r[3] for r in rows),
            "rss_sum_kb_max": max(r[4] for r in rows),
        }


class Run:
    """One server process for one scenario, with its memory traced from
    start to stop, and named time marks for the windows."""

    def __init__(self, ctx, name):
        self.ctx = ctx
        self.name = name
        self.marks = {}
        self.extra = {}

    def __enter__(self):
        self.ctx.server.start()
        self.sampler = Sampler(self.ctx.server.process.pid)
        self.sampler.start()
        self.pg = None
        if self.ctx.args.pg_container:
            self.pg = PgSampler(self.ctx.args.pg_container, self.ctx.database)
            self.pg.start()
        self.mark("start")
        return self

    def mark(self, name):
        self.marks[name] = time.time()

    def wait_idle(self):
        """Lets the server settle after start, then reads the idle window."""
        time.sleep(IDLE_SETTLE)
        self.mark("idle_from")
        time.sleep(IDLE_WINDOW)
        self.mark("idle_to")

    def rest(self, seconds=REST):
        self.mark("load_to")
        time.sleep(seconds)
        self.mark("rest_to")

    def __exit__(self, kind, *rest):
        self.mark("stop")
        try:
            if kind is None:
                self.extra["engine_decided"] = engine_decided(self.ctx.server)
                self.sampler.read()
                if self.sampler.status:
                    self.extra["proc_status_kb_at_end"] = dict(self.sampler.status)
                    self.extra["threads_at_end"] = thread_names(self.ctx.server.process.pid)
        finally:
            self.sampler.stop()
            if self.pg:
                self.pg.stop()
            self.max_rss_kb = stop_and_measure(self.ctx.server)
            # On Linux the kernel's figure also counts what the script itself
            # held when it forked the server (exec keeps the larger of the
            # two), so the process's own high-water mark, read just before
            # the stop, replaces it there.
            # VmHWM can trail the last sample a little (the kernel syncs
            # its per-thread counters lazily): the larger of the two.
            if "VmHWM" in self.sampler.status:
                self.max_rss_kb = max([self.sampler.status["VmHWM"]]
                                      + [kb for _, kb in self.sampler.samples])
        if kind is None:
            self.ctx.record(self)
        return False

    def median(self, start, end):
        values = self.sampler.between(self.marks[start], self.marks[end])
        return int(statistics.median(values)) if values else None

    def peak(self, start, end):
        values = self.sampler.between(self.marks[start], self.marks[end])
        return max(values) if values else None

    def settled(self):
        end = self.marks["rest_to"]
        values = self.sampler.between(end - 10, end)
        return int(statistics.median(values)) if values else None


def thread_names(pid):
    """How many threads of each name the process has (Linux): the Tokio
    workers follow the CPUs the process may use."""
    names = collections.Counter()
    for comm in Path(f"/proc/{pid}/task").glob("*/comm"):
        try:
            names[comm.read_text().strip()] += 1
        except OSError:
            pass
    return dict(names)


def stop_and_measure(server):
    """Stops the server and returns the most memory it ever held (the
    kernel's maximum resident set size for the process, in KiB), which no
    sampling can miss. On Linux it is at least the script's own resident
    size when it started the server; Run uses /proc's VmHWM there."""
    process = server.process
    if process is None or process.poll() is not None:
        return None
    process.terminate()
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    # bytes on macOS, KiB on Linux
    return usage.ru_maxrss // 1024 if sys.platform == "darwin" else usage.ru_maxrss


def engine_decided(server):
    """Messages the content filter decided since the process started, by
    disposition, from its Prometheus metrics (with the metrics token, so
    that no login adds a password hash to the memory measured)."""
    connection = http.client.HTTPSConnection(HOST, server.http_port,
                                             context=e2e.tls_context(), timeout=10)
    connection.request("GET", "/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    response = connection.getresponse()
    data = response.read()
    connection.close()
    if response.status != 200:
        return {"error": response.status}
    found = {}
    for match in re.finditer(rb'^rustpost_spam_messages_total\{disposition="([^"]+)"\} (\d+)',
                             data, re.M):
        found[match.group(1).decode()] = int(match.group(2))
    return found


# --- clients -------------------------------------------------------------------

def make_message(rng, rcpt, tag):
    """A generated message for `rcpt`: plain or HTML, personal or
    promotional, with links, a few KB."""
    kind = rng.choice(["plain", "plain", "html", "promo", "reply"])
    words = PROMO + WORDS if kind == "promo" else WORDS
    body = " ".join(rng.choice(words) for _ in range(rng.randint(80, 1200)))
    subject = " ".join(rng.choice(words) for _ in range(rng.randint(3, 8)))
    headers = (
        f"From: Eva <{SENDER}>\r\nTo: <{rcpt}>\r\nSubject: {subject} {tag}\r\n"
        f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\r\n"
        f"Message-ID: <{tag}@remote.test>\r\nMIME-Version: 1.0\r\n"
    )
    if kind == "reply":
        headers += f"In-Reply-To: <prev-{tag}@example.test>\r\n"
    if kind in ("html", "promo"):
        links = "".join(
            f'<p><a href="https://shop{rng.randint(1, 40)}.example.com/o?id={rng.randint(1, 10**6)}">'
            f'{rng.choice(words)}</a></p>' for _ in range(rng.randint(1, 8)))
        html = f"<html><body><p>{body}</p>{links}<img src=\"https://cdn.example.com/x.png\"></body></html>"
        return (headers + "Content-Type: multipart/alternative; boundary=b1\r\n\r\n"
                "--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body +
                "\r\n--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html +
                "\r\n--b1--\r\n").encode()
    return (headers + "Content-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n").encode()


def make_large(rng, rcpt, tag, attachment_bytes):
    """A message with one attachment of `attachment_bytes` random bytes
    (incompressible), base64-encoded."""
    data = base64.encodebytes(os.urandom(attachment_bytes)).replace(b"\n", b"\r\n")
    head = (
        f"From: Eva <{SENDER}>\r\nTo: <{rcpt}>\r\nSubject: report {tag}\r\n"
        f"Message-ID: <{tag}@remote.test>\r\nMIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=b1\r\n\r\n"
        "--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        + " ".join(rng.choice(WORDS) for _ in range(200)) +
        f"\r\n--b1\r\nContent-Type: application/pdf; name=\"report-{tag}.pdf\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        f"Content-Disposition: attachment; filename=\"report-{tag}.pdf\"\r\n\r\n"
    ).encode()
    return head + data + b"\r\n--b1--\r\n"


def deliver(server, rcpt, message, timeout=120):
    """One SMTP session on port 25 with STARTTLS, as another MTA would."""
    with smtplib.SMTP(HOST, server.smtp_port, local_hostname="client.test",
                      timeout=timeout) as smtp:
        smtp.ehlo("client.test")
        smtp.starttls(context=e2e.tls_context())
        smtp.ehlo("client.test")
        smtp.sendmail(SENDER, [rcpt], message)


def smtp_load(server, rng, recipients, messages, clients, stop=None):
    """`messages` deliveries (or until `stop` is set, when `messages` is
    None) by `clients` concurrent senders. Returns (sent, failed)."""
    lock = threading.Lock()
    counter = iter(range(10**9))
    sent = failed = 0
    seeds = [rng.random() for _ in range(clients)]

    def worker(n):
        nonlocal sent, failed
        local = random.Random(seeds[n])
        while not (stop and stop.is_set()):
            with lock:
                i = next(counter)
            if messages is not None and i >= messages:
                return
            rcpt = local.choice(recipients)
            try:
                deliver(server, rcpt, make_message(local, rcpt, f"m{n}-{i}-{time.time_ns()}"))
                with lock:
                    sent += 1
            except (OSError, smtplib.SMTPException):
                with lock:
                    failed += 1

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return sent, failed


def imap_login(server, user):
    client = imaplib.IMAP4_SSL(HOST, server.imaps_port, ssl_context=e2e.tls_context(),
                               timeout=60)
    client.login(user, PASSWORD)
    return client


def inbox_count(server, user):
    client = imap_login(server, user)
    try:
        _, data = client.status("INBOX", "(MESSAGES)")
        return int(re.search(rb"MESSAGES (\d+)", data[0]).group(1))
    finally:
        client.logout()


def seed(server, rng, targets, workers=8):
    """Tops up each account's INBOX to its target over IMAP APPEND."""
    jobs = []
    for user, target in targets.items():
        missing = target - inbox_count(server, user)
        jobs.extend([user] * max(0, missing))
    rng.shuffle(jobs)
    chunks = [jobs[i::workers] for i in range(workers)]
    seeds = [rng.random() for _ in chunks]

    def work(n):
        local = random.Random(seeds[n])
        clients = {}
        try:
            for i, user in enumerate(chunks[n]):
                if user not in clients:
                    clients[user] = imap_login(server, user)
                message = make_message(local, user, f"seed{n}-{i}-{time.time_ns()}")
                clients[user].append("INBOX", None, None, message)
        finally:
            for client in clients.values():
                client.logout()
        return len(chunks[n])

    with ThreadPoolExecutor(workers) as pool:
        return sum(pool.map(work, range(workers)))


class IdleConnection:
    """An IMAPS session selected on INBOX and waiting in IDLE."""

    def __init__(self, server, user):
        self.client = imap_login(server, user)
        self.client.select("INBOX")
        self.tag = self.client._new_tag()
        self.client.send(self.tag + b" IDLE\r\n")
        line = self.client.readline()
        if not line.startswith(b"+"):
            raise RuntimeError(f"IDLE not accepted: {line!r}")

    def close(self):
        try:
            self.client.send(b"DONE\r\n")
            self.client.shutdown()
        except OSError:
            pass


def open_idle(server, users, count, parallel):
    with ThreadPoolExecutor(parallel) as pool:
        return list(pool.map(lambda i: IdleConnection(server, users[i % len(users)]),
                             range(count)))


def imap_reader(server, user, stop, rng, counts):
    """FETCH and SEARCH on a large mailbox until `stop` is set."""
    client = imap_login(server, user)
    try:
        _, data = client.select("INBOX", readonly=True)
        total = int(data[0])
        while not stop.is_set():
            op = rng.choice(["headers", "search", "body", "flags"])
            if op == "headers":
                start = rng.randint(1, max(1, total - 200))
                client.fetch(f"{start}:{start + 199}",
                             "(UID FLAGS RFC822.SIZE INTERNALDATE ENVELOPE BODYSTRUCTURE)")
            elif op == "search":
                client.uid("SEARCH", None, "TEXT", rng.choice(WORDS + PROMO))
            elif op == "body":
                n = rng.randint(1, total)
                client.fetch(f"{n}:{min(total, n + 9)}", "(BODY.PEEK[])")
            else:
                client.fetch("1:*", "(UID FLAGS)")
            counts[op] += 1
    finally:
        client.logout()


class JmapSession:
    """A webmail session: one cookie login, then JMAP over one keep-alive
    HTTPS connection."""

    def __init__(self, server, user):
        self.server = server
        self.cookie, self.account = e2e.web_login(server, user)
        self.connection = None
        boxes = self.call([["Mailbox/get", {"accountId": self.account}, "m"]])
        self.inbox = next(m["id"] for m in boxes[0][1]["list"] if m["role"] == "inbox")

    def call(self, calls):
        body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                           "methodCalls": calls})
        headers = {"Content-Type": "application/json", "Cookie": self.cookie,
                   "X-RustPost-Request": "1"}
        for attempt in (0, 1):
            if self.connection is None:
                self.connection = http.client.HTTPSConnection(
                    HOST, self.server.http_port, context=e2e.tls_context(), timeout=60)
            try:
                self.connection.request("POST", "/jmap/api", body=body, headers=headers)
                response = self.connection.getresponse()
                data = response.read()
            except (OSError, http.client.HTTPException):
                self.connection.close()
                self.connection = None
                if attempt:
                    raise
                continue
            if response.status != 200:
                raise RuntimeError(f"JMAP answered {response.status}: {data[:200]}")
            return json.loads(data)["methodResponses"]

    def browse(self, rng):
        """A page of the INBOX, as the webmail's list asks for it, and now
        and then one message's body."""
        replies = self.call([
            ["Email/query", {"accountId": self.account,
                             "filter": {"inMailbox": self.inbox},
                             "sort": [{"property": "receivedAt", "isAscending": False}],
                             "position": rng.randint(0, 300), "limit": 50,
                             "calculateTotal": True}, "q"],
            ["Email/get", {"accountId": self.account,
                           "properties": ["id", "threadId", "mailboxIds", "keywords",
                                          "from", "to", "subject", "receivedAt", "size",
                                          "preview", "hasAttachment"],
                           "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}},
             "g"],
        ])
        ids = replies[0][1].get("ids") or []
        if ids and rng.random() < 0.2:
            self.call([["Email/get", {"accountId": self.account, "ids": [rng.choice(ids)],
                                      "properties": ["bodyValues", "textBody", "htmlBody",
                                                     "attachments"],
                                      "fetchHTMLBodyValues": True}, "b"]])
            return 2
        return 1

    def close(self):
        if self.connection:
            self.connection.close()


def open_jmap(server, users, count, parallel=8):
    # Few logins at a time: the login limiter counts attempts in flight
    # per address (30), and every one costs an Argon2 hash.
    with ThreadPoolExecutor(parallel) as pool:
        return list(pool.map(lambda i: JmapSession(server, users[i % len(users)]), range(count)))


def jmap_load(sessions, stop, rng, counts):
    seeds = [rng.random() for _ in sessions]

    def worker(n):
        local = random.Random(seeds[n])
        while not stop.is_set():
            try:
                counts["requests"] += sessions[n].browse(local)
            except (OSError, RuntimeError, http.client.HTTPException):
                counts["errors"] += 1
                time.sleep(0.5)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(len(sessions))]
    for t in threads:
        t.start()
    return threads


def large_load(server, rng, recipients, count, parallel, low, high):
    sizes = [rng.randint(low, high) for _ in range(count)]
    seeds = [rng.random() for _ in range(count)]

    def one(i):
        local = random.Random(seeds[i])
        rcpt = local.choice(recipients)
        message = make_large(local, rcpt, f"large{i}-{time.time_ns()}", sizes[i])
        deliver(server, rcpt, message, timeout=600)
        return len(message)

    with ThreadPoolExecutor(parallel) as pool:
        lengths = list(pool.map(one, range(count)))
    return sizes, lengths


# --- scenarios -----------------------------------------------------------------

class Context:
    def __init__(self, args, server, database):
        self.args = args
        self.server = server
        self.database = database
        self.rng = random.Random(args.seed)
        self.users = users_of(e2e.DOMAIN, 10)
        self.results = []
        self.out = Path(args.out)
        (self.out / "traces").mkdir(parents=True, exist_ok=True)

    def record(self, run):
        def mb(kb):
            return None if kb is None else round(kb / 1024, 1)

        result = {"scenario": run.name, "extra": run.extra}
        windows = {"idle": run.median("idle_from", "idle_to")}
        if "load_from" in run.marks:
            windows["peak_sampled"] = run.peak("load_from", "stop")
        if "rest_to" in run.marks:
            windows["settled"] = run.settled()
        for key, value in list(run.extra.pop("windows_kb", {}).items()):
            windows[key] = value
        windows["max_rss"] = run.max_rss_kb
        result["rss_mb"] = {k: mb(v) for k, v in windows.items()}
        if "load_from" in run.marks:
            result["load_seconds"] = round(run.marks["load_to"] - run.marks["load_from"], 1)
        if run.pg:
            result["postgres"] = {
                "idle": run.pg.summary(run.marks["idle_from"], run.marks["idle_to"]),
                "load": run.pg.summary(run.marks.get("load_from", 0), run.marks.get("load_to", 0)),
            }
        self.results.append(result)
        with open(self.out / "traces" / f"{run.name}.csv", "w") as trace:
            trace.write("seconds,rss_kb\n")
            start = run.marks["start"]
            for t, kb in run.sampler.samples:
                trace.write(f"{t - start:.1f},{kb}\n")
        print(f"  {run.name}: RSS MB {result['rss_mb']}  {json.dumps(run.extra)}", flush=True)
        if run.pg:
            print(f"  postgres: {json.dumps(result['postgres'])}", flush=True)
        self.save()

    def save(self):
        (self.out / "results.json").write_text(json.dumps({
            "conditions": conditions(self.args), "results": self.results}, indent=2))


def scenario_idle(ctx):
    print("1. idle", flush=True)
    with Run(ctx, "1-idle") as run:
        run.wait_idle()
        time.sleep(20)
        run.mark("late")
        run.extra["windows_kb"] = {"idle_40s": run.median("idle_to", "late")}


def scenario_smtp(ctx, name="2-smtp", recipients=None):
    a = ctx.args
    recipients = recipients or ctx.users
    print(f"{name}: {a.smtp_clients} SMTP clients, {a.smtp_messages} messages "
          f"to {len(recipients)} accounts", flush=True)
    with Run(ctx, name) as run:
        run.wait_idle()
        run.mark("load_from")
        sent, failed = smtp_load(ctx.server, ctx.rng, recipients, a.smtp_messages, a.smtp_clients)
        run.extra.update(sent=sent, failed=failed,
                         messages_per_second=round(sent / (time.time() - run.marks["load_from"]), 1))
        run.rest()


def scenario_seed(ctx):
    a = ctx.args
    large, rest = a.imap_large_mailbox, (a.imap_messages - 2 * a.imap_large_mailbox) // 8
    targets = {u: (large if i < 2 else rest) for i, u in enumerate(ctx.users)}
    print(f"seed: INBOXes topped up to {sum(targets.values())} messages over IMAP APPEND",
          flush=True)
    with Run(ctx, "seed") as run:
        run.wait_idle()
        run.mark("load_from")
        appended = seed(ctx.server, ctx.rng, targets)
        run.extra.update(appended=appended,
                         inbox_total=sum(inbox_count(ctx.server, u) for u in ctx.users))
        run.rest(10)


def scenario_imap(ctx):
    a = ctx.args
    print(f"3. imap: {a.imap_idle} IDLE connections, {a.imap_readers} readers", flush=True)
    with Run(ctx, "3-imap") as run:
        run.wait_idle()
        run.mark("load_from")
        idle = open_idle(ctx.server, ctx.users, a.imap_idle, a.imap_login_parallel)
        run.mark("idle_open")
        time.sleep(15)
        run.mark("idle_steady")
        stop = threading.Event()
        counts = collections.Counter()
        readers = [threading.Thread(target=imap_reader, args=(
            ctx.server, ctx.users[i % 2], stop, random.Random(ctx.rng.random()), counts))
            for i in range(a.imap_readers)]
        for t in readers:
            t.start()
        delivered = 0
        until = time.time() + a.load_seconds
        while time.time() < until:
            rcpt = ctx.rng.choice(ctx.users)
            deliver(ctx.server, rcpt, make_message(ctx.rng, rcpt, f"wake{delivered}-{time.time_ns()}"))
            delivered += 1
            time.sleep(1)
        stop.set()
        for t in readers:
            t.join()
        run.mark("readers_done")
        for c in idle:
            c.close()
        run.extra.update(idle_connections=len(idle), reader_ops=dict(counts),
                         deliveries_during=delivered,
                         windows_kb={
                             "login_burst_peak": run.peak("load_from", "idle_open"),
                             "with_idle_only": run.median("idle_open", "idle_steady"),
                         })
        run.rest()


def scenario_jmap(ctx):
    a = ctx.args
    print(f"4. jmap: {a.jmap_sessions} sessions", flush=True)
    with Run(ctx, "4-jmap") as run:
        run.wait_idle()
        run.mark("load_from")
        sessions = open_jmap(ctx.server, ctx.users, a.jmap_sessions)
        run.mark("logged_in")
        stop = threading.Event()
        counts = collections.Counter()
        threads = jmap_load(sessions, stop, ctx.rng, counts)
        time.sleep(a.load_seconds)
        stop.set()
        for t in threads:
            t.join()
        for s in sessions:
            s.close()
        run.extra.update(sessions=len(sessions), requests=counts["requests"],
                         errors=counts["errors"],
                         requests_per_second=round(counts["requests"] / a.load_seconds, 1),
                         windows_kb={"login_peak": run.peak("load_from", "logged_in")})
        run.rest()


def scenario_large(ctx):
    a = ctx.args
    print(f"5. large: {a.large_count} messages, {a.large_parallel} at a time", flush=True)
    with Run(ctx, "5-large") as run:
        run.wait_idle()
        run.mark("load_from")
        sizes, lengths = large_load(ctx.server, ctx.rng, ctx.users, a.large_count,
                                    a.large_parallel, a.large_min, a.large_max)
        run.extra.update(attachment_mb=[round(min(sizes) / 2**20, 1), round(max(sizes) / 2**20, 1)],
                         message_mb=[round(min(lengths) / 2**20, 1), round(max(lengths) / 2**20, 1)],
                         delivered=len(lengths))
        run.rest()


def scenario_mixed(ctx):
    a = ctx.args
    print(f"6. mixed for {a.mixed_seconds} s", flush=True)
    with Run(ctx, "6-mixed") as run:
        run.wait_idle()
        run.mark("load_from")
        idle = open_idle(ctx.server, ctx.users, a.imap_idle, a.imap_login_parallel)
        sessions = open_jmap(ctx.server, ctx.users, a.jmap_sessions)
        stop = threading.Event()
        counts = collections.Counter()
        jmap_threads = jmap_load(sessions, stop, ctx.rng, counts)
        readers = [threading.Thread(target=imap_reader, args=(
            ctx.server, ctx.users[i % 2], stop, random.Random(ctx.rng.random()), counts))
            for i in range(2)]
        for t in readers:
            t.start()
        smtp_result = {}

        def smtp_stream():
            sent, failed = smtp_load(ctx.server, ctx.rng, ctx.users, None, 4, stop)
            smtp_result.update(sent=sent, failed=failed)

        smtp = threading.Thread(target=smtp_stream)
        smtp.start()
        large = 0
        until = time.time() + a.mixed_seconds
        while time.time() < until:
            large_load(ctx.server, ctx.rng, ctx.users, 1, 1, a.large_min, a.large_max)
            large += 1
            stop.wait(15)
        stop.set()
        for t in jmap_threads + readers + [smtp]:
            t.join()
        for c in idle:
            c.close()
        for s in sessions:
            s.close()
        run.extra.update(idle_connections=len(idle), jmap_sessions=len(sessions),
                         jmap_requests=counts["requests"], jmap_errors=counts["errors"],
                         imap_reader_ops=sum(v for k, v in counts.items()
                                             if k not in ("requests", "errors")),
                         smtp=smtp_result, large_messages=large)
        run.rest(60)


def scenario_tenants(ctx):
    a = ctx.args
    per_domain = a.accounts // a.domains
    domains = [e2e.DOMAIN] + [f"d{n:02d}.test" for n in range(1, a.domains)]
    print(f"7. tenants: {len(domains)} domains, {per_domain} accounts each", flush=True)
    created = add_accounts(ctx, domains, per_domain)
    recipients = [u for d in domains for u in users_of(d, per_domain)]
    print(f"  created {created} domains and accounts", flush=True)
    scenario_smtp(ctx, "7-tenants", recipients)
    ctx.results[-1]["extra"].update(domains=len(domains), accounts=len(recipients))
    ctx.save()


def scenario_logins(ctx):
    a = ctx.args
    print(f"8. logins: {a.logins} IMAP logins, {a.imap_login_parallel} at a time", flush=True)
    with Run(ctx, "8-logins") as run:
        run.wait_idle()
        run.mark("load_from")

        def once(i):
            imap_login(ctx.server, ctx.users[i % len(ctx.users)]).logout()

        with ThreadPoolExecutor(a.imap_login_parallel) as pool:
            list(pool.map(once, range(a.logins)))
        run.extra.update(logins=a.logins, parallel=a.imap_login_parallel)
        run.rest()


def add_accounts(ctx, domains, per_domain):
    """Domains and accounts through the command line, a few at a time."""
    server = ctx.server
    env = {"RUSTPOST_PASSWORD": PASSWORD}
    existing = set(ctx.users)
    new_domains = [d for d in domains if d != e2e.DOMAIN]
    for d in new_domains:
        server.admin("domain", "add", d)
    users = [u for d in domains for u in users_of(d, per_domain) if u not in existing]
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(lambda u: server.admin("user", "add", u, env=env), users))
    return len(new_domains) + len(users)


SCENARIOS = {
    "1": [scenario_idle],
    "2": [scenario_smtp, scenario_seed],
    "3": [scenario_imap],
    "4": [scenario_jmap],
    "5": [scenario_large],
    "6": [scenario_mixed],
    "7": [scenario_tenants],
    "8": [scenario_logins],
}


def conditions(args):
    def sh(*command):
        try:
            return subprocess.run(command, capture_output=True, text=True).stdout.strip()
        except OSError:
            return ""

    return {
        "date": time.strftime("%Y-%m-%d %H:%M %Z"),
        "machine": " ".join(filter(None, [sh("sysctl", "-n", "machdep.cpu.brand_string"),
                                          platform.machine()])) or platform.processor(),
        "cpus": os.cpu_count(),
        "os": f"{platform.system()} {platform.release()}",
        "load_average_at_start": os.getloadavg(),
        "binary": args.binary,
        "commit": sh("git", "-C", str(HERE), "rev-parse", "--short", "HEAD"),
        "seed": args.seed,
        "sizes": {k: v for k, v in vars(args).items()
                  if k not in ("binary", "postgres", "out", "pg_container")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    parser.add_argument("--out", default=None, help="results directory (default: a temporary one)")
    parser.add_argument("--scenarios", default="1,2,3,4,5,6,7",
                        help="also 8: logins only, to see what password hashing holds")
    parser.add_argument("--pg-container", help="Docker container of the PostgreSQL server")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--quick", action="store_true", help="small sizes, for a smoke run")
    parser.add_argument("--smtp-clients", type=int, default=8)
    parser.add_argument("--smtp-messages", type=int, default=800)
    parser.add_argument("--imap-messages", type=int, default=5000,
                        help="messages in the 10 INBOXes together")
    parser.add_argument("--imap-large-mailbox", type=int, default=1000,
                        help="messages in each of the two INBOXes the readers use")
    parser.add_argument("--imap-idle", type=int, default=200)
    parser.add_argument("--imap-readers", type=int, default=4)
    parser.add_argument("--imap-login-parallel", type=int, default=20)
    parser.add_argument("--jmap-sessions", type=int, default=50)
    parser.add_argument("--load-seconds", type=int, default=60,
                        help="how long the IMAP readers and the JMAP sessions run")
    parser.add_argument("--large-count", type=int, default=20)
    parser.add_argument("--large-parallel", type=int, default=4)
    parser.add_argument("--large-min", type=int, default=10 * 2**20,
                        help="smallest attachment in bytes, before base64")
    parser.add_argument("--large-max", type=int, default=18 * 2**20,
                        help="largest attachment in bytes, before base64; the encoded "
                             "message must stay under the 25 MiB SMTP limit")
    parser.add_argument("--mixed-seconds", type=int, default=180)
    parser.add_argument("--logins", type=int, default=100)
    parser.add_argument("--domains", type=int, default=50)
    parser.add_argument("--accounts", type=int, default=500)
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    if args.quick:
        global IDLE_SETTLE, IDLE_WINDOW, REST
        IDLE_SETTLE, IDLE_WINDOW, REST = 2, 3, 3
        args.smtp_messages, args.imap_messages, args.imap_large_mailbox = 40, 300, 60
        args.imap_idle, args.jmap_sessions, args.load_seconds = 20, 5, 5
        args.large_count, args.large_parallel = 2, 2
        args.large_min, args.large_max = 2**20, 2 * 2**20
        args.mixed_seconds, args.domains, args.accounts = 10, 5, 50
        args.logins = 20
    args.binary = os.path.abspath(args.binary)
    database = re.sub(r"[?#].*", "", args.postgres).rsplit("/", 1)[-1]

    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}", flush=True)
    try:
        with tempfile.TemporaryDirectory() as workdir:
            args.out = args.out or str(Path(workdir) / "results")
            server = e2e.Server(args.binary, workdir, schema.server_url)
            server.config.write_text(server.config.read_text().replace(
                "[antispam]\n", f"[antispam]\nmetrics_token = {e2e.toml_string(METRICS_TOKEN)}\n", 1))
            ctx = Context(args, server, database)
            server.admin("domain", "add", e2e.DOMAIN)
            for user in ctx.users:
                server.admin("user", "add", user, env={"RUSTPOST_PASSWORD": PASSWORD})
            try:
                for key in args.scenarios.split(","):
                    for scenario in SCENARIOS[key.strip()]:
                        scenario(ctx)
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                server.stop()
            print(f"results in {args.out}/results.json")
    finally:
        schema.drop()


if __name__ == "__main__":
    main()
