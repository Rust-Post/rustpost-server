#!/usr/bin/env python3
"""End-to-end test of the running binary, using independent clients.

Exercises M1's exit criterion: mail sent over real SMTP and TLS is readable
over real IMAP, and `kill -9` loses nothing the server acknowledged. Also
checks the webmail's login and session API over HTTPS, the admin API (an
admin granted from the command line creates a user who can then log in over
IMAP until the admin disables them), authenticated submission on 587
and 465 delivered through the queue to a second user, and inbound protection:
SPF and DMARC are verified against a name server that this script runs, so
mail that fails a sender's policy is refused or lands in Junk and no DNS
query leaves the machine. The same name server plays two DNS blocklists for
the antispam settings an administrator saves through the admin API: they
reach the running server without a restart, a listed client is refused, and
a blocklist that answers 127.255.255.254 is reported as refusing us and
lists nobody.

Calendar scheduling (docs/calendar.md section 6): an organizer invites a
local and an outside attendee through JMAP. The local one gets the event
and an email and accepts from the webmail by the email's id; the outside
one's invitation reaches an SMTP sink this script runs (the queue is
pointed at it through the fake name server's MX record) and is checked for
its iMIP structure. A REPLY from the outside domain that passes DMARC
updates the organizer's event; a forged one does not. Deleting the event
cancels it for both.

Mail filters (docs/sieve.md): scripts saved over JMAP for a few users
(out of office and runs on a folder too, as the webmail does) file mail
into folders with flags (checked over IMAP), redirect to the SMTP sink
with Delivered-To and a DKIM signature, refuse with 550 at DATA, stop a
loop between two local users with one error notice, and a run moves
matching messages out of the INBOX. Out of office replies once to a
sender, never to lists or automated mail, and once only when two server
processes on the same database deliver to that user at the same moment.

Contacts (docs/contacts.md): a card created through JMAP is read over
CardDAV and one PUT over CardDAV appears in JMAP; an Apple-style 3.0 group
edited through JMAP keeps its X- form; a three-card .vcf with a duplicate
is imported; a send over SMTP submission makes a recent suggestion that
forgetting removes; a user an administrator hides leaves the suggestions
and the directory account; ContactKey/get finds a card's KEY and a key
published in the directory (written into the database, as no API
publishes one before the crypto design).

The server runs on PostgreSQL. Give the URL of a database the test may use
with --postgres or RUSTPOST_E2E_POSTGRES_URL; each run creates a schema of
its own there and drops it at the end, so runs never see each other's data.

Usage: interop/e2e.py path/to/rustpost [--postgres URL]
Standard library only, plus the `openssl` command for a throwaway certificate.
"""

import argparse
import base64
import email
import email.policy
import email.utils
import hashlib
import hmac
import http.client
import imaplib
import json
import os
import re
import signal
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

DOMAIN = "example.test"
USER = f"ana@{DOMAIN}"
BOB = f"bob@{DOMAIN}"
PASSWORD = "e2e-password"
ADMIN = f"root@{DOMAIN}"
HOST = "127.0.0.1"


def toml_string(value):
    """`value` as a TOML basic string: quotes, backslashes and control
    characters escaped, so that a path or URL with any of them stays one
    value. Everything the harness writes into a configuration goes through
    this."""
    escapes = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n",
               "\f": "\\f", "\r": "\\r"}
    out = []
    for char in str(value):
        if char in escapes:
            out.append(escapes[char])
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04X}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def toml_values(text, expected):
    """Checks that the configuration `text` parses and holds `expected`
    ({(table, key): value}), where Python has a TOML parser (3.11 and
    later): a value that broke out of its string fails here, not as a
    server that will not start."""
    try:
        import tomllib
    except ImportError:
        return
    parsed = tomllib.loads(text)
    for (table, key), value in expected.items():
        found = parsed.get(table, {}).get(key)
        if found != value:
            raise AssertionError(f"[{table}] {key} reads back as {found!r}, not {value!r}")


def test_toml_string():
    """The encoding round-trips through a TOML parser."""
    for value in ['/tmp/RustPost "QA"/webmail', "C:\\web\\root", "tab\there\nline\x7f\x01",
                  "ñ/ü", "postgres://u:p\"w\\@h/db?options=-c%20search_path%3Dx"]:
        toml_values(f"[t]\nv = {toml_string(value)}\n", {("t", "v"): value})


def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


class NameServer(threading.Thread):
    """Authoritative for everything, over UDP: the server's inbound checks
    are pointed here, so they see exactly these records and nothing else.

    The test client (127.0.0.1, HELO client.test) is a legitimate sender for
    remote.test. strict.test and careful.test allow no sender at all and
    publish DMARC policies of reject and quarantine.
    """

    TXT = {
        "remote.test": "v=spf1 ip4:127.0.0.1 -all",
        "strict.test": "v=spf1 -all",
        "_dmarc.strict.test": "v=DMARC1; p=reject",
        "careful.test": "v=spf1 -all",
        "_dmarc.careful.test": "v=DMARC1; p=quarantine",
        "partner.test": "v=spf1 ip4:127.0.0.1 -all",
        "_dmarc.partner.test": "v=DMARC1; p=none",
    }
    # ok.e2e.test is a well-formed blocklist: it lists the test entry
    # 127.0.0.2 and nothing else. bl.e2e.test also lists the test client,
    # which is 127.0.0.1, the one address no real list may have, so its own
    # test rightly complains. public.e2e.test answers like Spamhaus does
    # through a public resolver: 127.255.255.254, which means "I will not
    # tell you", never "listed".
    A = {
        "client.test": "127.0.0.1",
        "mx.partner.test": "127.0.0.1",
        "2.0.0.127.ok.e2e.test": "127.0.0.2",
        "1.0.0.127.bl.e2e.test": "127.0.0.2",
        "2.0.0.127.bl.e2e.test": "127.0.0.2",
        "1.0.0.127.public.e2e.test": "127.255.255.254",
        "2.0.0.127.public.e2e.test": "127.255.255.254",
    }
    PTR = {"1.0.0.127.in-addr.arpa": "client.test"}
    # partner.test is an outside domain whose mail goes to the SMTP sink
    # (the queue is pointed at it): calendar invitations to its users land
    # there. It authorizes the test client, so mail "from" it passes SPF
    # and, aligned, DMARC.
    MX = {"partner.test": (10, "mx.partner.test")}

    def __init__(self):
        super().__init__(daemon=True)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((HOST, 0))
        self.port = self.socket.getsockname()[1]

    def run(self):
        while True:
            query, peer = self.socket.recvfrom(4096)
            try:
                self.socket.sendto(self.answer(query), peer)
            except (IndexError, struct.error, UnicodeError):
                pass

    def answer(self, query):
        labels, at = [], 12
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode("ascii").lower())
            at += query[at] + 1
        (kind,) = struct.unpack("!H", query[at + 1:at + 3])
        question = query[12:at + 5]
        name = ".".join(labels)

        data = []
        if kind == 16 and name in self.TXT:
            text = self.TXT[name].encode()
            data.append(bytes([len(text)]) + text)
        elif kind == 1 and name in self.A:
            data.append(socket.inet_aton(self.A[name]))
        elif kind == 12 and name in self.PTR:
            data.append(self.encode_name(self.PTR[name]))
        elif kind == 15 and name in self.MX:
            preference, exchange = self.MX[name]
            data.append(struct.pack("!H", preference) + self.encode_name(exchange))
        exists = any(name in table for table in (self.TXT, self.A, self.PTR, self.MX))
        # A response, authoritative, recursion available; NXDOMAIN if unknown.
        flags = 0x8580 | (0 if exists else 3)
        header = query[:2] + struct.pack("!HHHHH", flags, 1, len(data), 0, 0)
        records = b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(rdata)) + rdata
            for rdata in data
        )
        return header + question + records

    @staticmethod
    def encode_name(name):
        """A domain name in wire format, uncompressed."""
        return b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"


class SmtpSink(threading.Thread):
    """The outside world's mail server: plain ESMTP on 127.0.0.1 that
    accepts every message and keeps it as (mail_from, rcpts, raw bytes)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.socket = socket.socket()
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((HOST, 0))
        self.socket.listen(16)
        self.port = self.socket.getsockname()[1]
        self.lock = threading.Lock()
        self.messages = []

    def run(self):
        while True:
            conn, _ = self.socket.accept()
            threading.Thread(target=self.session, args=(conn,), daemon=True).start()

    def session(self, conn):
        reader = conn.makefile("rb")

        def reply(text):
            conn.sendall(text.encode() + b"\r\n")

        try:
            reply("220 mx.partner.test ESMTP sink")
            mail_from, rcpts = None, []
            while True:
                line = reader.readline()
                if not line:
                    return
                command = line.decode("utf-8", "replace").strip()
                verb = command.split(" ", 1)[0].upper()
                if verb == "EHLO":
                    reply("250-mx.partner.test")
                    reply("250 8BITMIME")
                elif verb == "HELO":
                    reply("250 mx.partner.test")
                elif verb == "MAIL":
                    match = re.search(r"<([^>]*)>", command)
                    mail_from, rcpts = (match.group(1) if match else ""), []
                    reply("250 2.1.0 ok")
                elif verb == "RCPT":
                    match = re.search(r"<([^>]*)>", command)
                    rcpts.append(match.group(1) if match else "")
                    reply("250 2.1.5 ok")
                elif verb == "DATA":
                    if mail_from is None or not rcpts:
                        reply("503 5.5.1 MAIL and RCPT first")
                        continue
                    reply("354 go ahead")
                    data = b""
                    while True:
                        line = reader.readline()
                        if not line or line in (b".\r\n", b".\n"):
                            break
                        data += line[1:] if line.startswith(b".") else line
                    with self.lock:
                        self.messages.append((mail_from, rcpts, data))
                    mail_from, rcpts = None, []
                    reply("250 2.0.0 queued")
                elif verb == "RSET":
                    mail_from, rcpts = None, []
                    reply("250 2.0.0 ok")
                elif verb == "NOOP":
                    reply("250 2.0.0 ok")
                elif verb == "QUIT":
                    reply("221 2.0.0 bye")
                    return
                else:
                    reply("502 5.5.2 not implemented")
        except OSError:
            pass
        finally:
            conn.close()

    def received(self):
        with self.lock:
            return list(self.messages)

    def wait(self, predicate, seconds=15):
        """The messages received so far once `predicate(messages)` holds,
        or when time runs out."""
        deadline = time.time() + seconds
        while True:
            found = self.received()
            if predicate(found) or time.time() > deadline:
                return found
            time.sleep(0.1)


class Postgres:
    """Just enough of the PostgreSQL protocol to run plain statements: the
    simple query protocol, with trust, password, MD5 or SCRAM-SHA-256
    authentication and no TLS (the database is expected on this machine or
    a private network)."""

    def __init__(self, url):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("postgres", "postgresql"):
            raise ValueError(f"not a PostgreSQL URL: {url}")
        self.user = urllib.parse.unquote(parts.username or os.environ.get("USER", ""))
        self.password = urllib.parse.unquote(parts.password or os.environ.get("PGPASSWORD", ""))
        database = urllib.parse.unquote(parts.path.lstrip("/")) or self.user
        self.sock = socket.create_connection((parts.hostname or "localhost", parts.port or 5432), 10)
        params = b"".join(
            key.encode() + b"\0" + value.encode() + b"\0"
            for key, value in (("user", self.user), ("database", database))
        ) + b"\0"
        body = struct.pack("!I", 196608) + params
        self.sock.sendall(struct.pack("!I", len(body) + 4) + body)
        self._authenticate()
        self._until_ready()

    def _send(self, kind, body):
        self.sock.sendall(kind + struct.pack("!I", len(body) + 4) + body)

    def _read_exact(self, n):
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("PostgreSQL closed the connection")
            data += chunk
        return data

    def _receive(self):
        kind = self._read_exact(1)
        (length,) = struct.unpack("!I", self._read_exact(4))
        body = self._read_exact(length - 4)
        if kind == b"E":
            fields = dict((f[:1], f[1:].decode(errors="replace")) for f in body.split(b"\0") if f)
            raise RuntimeError(f"PostgreSQL: {fields.get(b'M', body)}")
        return kind, body

    def _authenticate(self):
        while True:
            kind, body = self._receive()
            if kind != b"R":
                raise RuntimeError(f"unexpected PostgreSQL message {kind!r} during login")
            (code,) = struct.unpack("!I", body[:4])
            if code == 0:
                return
            if code == 3:
                self._send(b"p", self.password.encode() + b"\0")
            elif code == 5:
                raise RuntimeError(
                    "PostgreSQL MD5 authentication is unsupported; use SCRAM-SHA-256"
                )
            elif code == 10:
                self._scram(body[4:])
            else:
                raise RuntimeError(f"unsupported PostgreSQL authentication {code}")

    def _scram(self, mechanisms):
        if b"SCRAM-SHA-256" not in mechanisms.split(b"\0"):
            raise RuntimeError("PostgreSQL offers no SCRAM-SHA-256")
        nonce = base64.b64encode(os.urandom(18)).decode()
        first_bare = f"n=,r={nonce}"
        first = ("n,," + first_bare).encode()
        self._send(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first)
        kind, body = self._receive()
        server_first = body[4:].decode()
        fields = dict(item.split("=", 1) for item in server_first.split(","))
        if not fields["r"].startswith(nonce):
            raise RuntimeError("PostgreSQL SCRAM nonce mismatch")
        salted = hashlib.pbkdf2_hmac(
            "sha256", self.password.encode(), base64.b64decode(fields["s"]), int(fields["i"])
        )
        client_key = hmac.digest(salted, b"Client Key", "sha256")
        without_proof = f"c=biws,r={fields['r']}"
        auth = f"{first_bare},{server_first},{without_proof}".encode()
        signature = hmac.digest(hashlib.sha256(client_key).digest(), auth, "sha256")
        proof = bytes(a ^ b for a, b in zip(client_key, signature))
        self._send(b"p", f"{without_proof},p={base64.b64encode(proof).decode()}".encode())
        kind, body = self._receive()
        server_key = hmac.digest(salted, b"Server Key", "sha256")
        expected = base64.b64encode(hmac.digest(server_key, auth, "sha256")).decode()
        if body[4:].decode() != f"v={expected}":
            raise RuntimeError("PostgreSQL server signature mismatch")

    def _until_ready(self):
        while self._receive()[0] != b"Z":
            pass

    def execute(self, sql):
        self._send(b"Q", sql.encode() + b"\0")
        self._until_ready()

    def close(self):
        try:
            self._send(b"X", b"")
        finally:
            self.sock.close()


class Schema:
    """A schema of this run's own in the given database. The server gets a
    URL that puts it first on the search path, so every table it creates
    lands there."""

    def __init__(self, url):
        self.url = url
        self.name = f"rp_e2e_{int(time.time())}_{uuid.uuid4().hex}"
        self._run(f"CREATE SCHEMA {self.name}")
        options = urllib.parse.quote(f"-c search_path={self.name}")
        self.server_url = f"{url}{'&' if '?' in url else '?'}options={options}"

    def _run(self, sql):
        db = Postgres(self.url)
        try:
            db.execute(sql)
        finally:
            db.close()

    def drop(self):
        self._run(f"DROP SCHEMA IF EXISTS {self.name} CASCADE")


class Server:
    def __init__(self, binary, workdir, postgres):
        self.postgres = postgres
        self.dns = NameServer()
        self.dns.start()
        self.sink = SmtpSink()
        self.sink.start()
        self.binary = binary
        self.workdir = Path(workdir)
        self.smtp_port = free_port()
        self.submission_port = free_port()
        self.submissions_port = free_port()
        self.imap_port = free_port()
        self.imaps_port = free_port()
        self.http_port = free_port()
        self.process = None
        self.log = open(self.workdir / "server.log", "ab")
        self.config = self.workdir / "rustpost.toml"
        cert, key = self.workdir / "cert.pem", self.workdir / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
            check=True, capture_output=True,
        )
        self.blobs = f"{self.workdir}/blobs"
        self.config.write_text(f"""
hostname = "mail.{DOMAIN}"
[store]
url = {toml_string(postgres)}
[blobs]
path = {toml_string(self.blobs)}
[tls]
cert = {toml_string(cert)}
key = {toml_string(key)}
[smtp]
listen = "{HOST}:{self.smtp_port}"
[submission]
listen = "{HOST}:{self.submission_port}"
tls_listen = "{HOST}:{self.submissions_port}"
[imap]
listen = "{HOST}:{self.imap_port}"
tls_listen = "{HOST}:{self.imaps_port}"
[http]
listen = "{HOST}:{self.http_port}"
[antispam]
nameservers = ["{HOST}:{self.dns.port}"]
[outbound]
nameservers = ["{HOST}:{self.dns.port}"]
smtp_port = {self.sink.port}
allow_loopback = true
""")
        toml_values(self.config.read_text(), {
            ("store", "url"): postgres, ("blobs", "path"): self.blobs,
            ("tls", "cert"): str(cert), ("tls", "key"): str(key),
        })

    def admin(self, *args, env=None):
        subprocess.run(
            [self.binary, "--config", self.config, *args],
            check=True, stdout=subprocess.DEVNULL, env={**os.environ, **(env or {})},
        )

    def start(self):
        self.process = subprocess.Popen(
            [self.binary, "--config", self.config, "serve"],
            stdout=self.log, stderr=self.log,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                for port in (self.smtp_port, self.http_port):
                    socket.create_connection((HOST, port), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"server did not start, see {self.log.name}")

    def kill9(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.process.wait()


def tls_context():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def send(server, subject, body="hola", timeout=10, sender="eva@remote.test", headers=""):
    message = (
        f"{headers}From: Eva <{sender}>\r\nTo: {USER}\r\nSubject: {subject}\r\n"
        f"Message-ID: <{subject}@remote.test>\r\n\r\n{body}\r\n"
    )
    # local_hostname avoids a reverse DNS lookup that can take many seconds.
    with smtplib.SMTP(
        HOST, server.smtp_port, local_hostname="client.test", timeout=timeout
    ) as smtp:
        smtp.ehlo("client.test")
        smtp.starttls(context=tls_context())
        smtp.ehlo("client.test")
        smtp.sendmail(sender, [USER], message.encode())


def imap(server, user=USER):
    client = imaplib.IMAP4_SSL(HOST, server.imaps_port, ssl_context=tls_context())
    client.login(user, PASSWORD)
    return client


def subjects(server):
    client = imap(server)
    client.select("INBOX", readonly=True)
    _, data = client.uid("SEARCH", None, "ALL")
    found = []
    uids = data[0].split()
    if uids:
        _, parts = client.uid(
            "FETCH", b",".join(uids).decode(), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])"
        )
        for part in parts:
            if isinstance(part, tuple):
                found.append(email.message_from_bytes(part[1])["Subject"])
    client.logout()
    return found


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"  ok: {message}")


def test_round_trip(server):
    print("round trip over TLS")
    body = "Cuerpo con acentos: canción\r\n..línea con punto"
    send(server, "round-trip", body=body)

    client = imap(server)
    status, _ = client.select("INBOX")
    check(status == "OK", "IMAPS login and SELECT")
    _, data = client.uid("FETCH", "1:*", "(BODY.PEEK[] FLAGS)")
    raw = data[0][1]
    parsed = email.message_from_bytes(raw)
    check(parsed["Subject"] == "round-trip", "subject survives")
    check(parsed["Received"] is not None, "server added a Received header")
    check(body.encode() in raw, "body is byte-exact")

    client.uid("STORE", "1", "+FLAGS", r"(\Seen)")
    _, data = client.uid("FETCH", "1", "(FLAGS)")
    check(b"\\Seen" in data[0], "STORE persists flags")
    client.logout()


def imap_date(seconds):
    """An IMAP search date (RFC 3501 date-text), whatever the locale."""
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    day = time.gmtime(seconds)
    return f"{day.tm_mday}-{months[day.tm_mon - 1]}-{day.tm_year}"


def test_search(server):
    print("IMAP SEARCH as mobile clients use it")
    send(server, "Search-Check Factura", body="Lleve zanahorias, por favor.",
         sender="eva@remote.test")
    client = imap(server)
    client.select("INBOX", readonly=True)
    ours = newest_uid(client).encode()

    def uids(*criteria):
        # imaplib sends arguments as they are: strings with spaces need quotes.
        status, data = client.uid("SEARCH", None, *criteria)
        if status != "OK":
            raise AssertionError(f"UID SEARCH {' '.join(criteria)}: {status} {data}")
        return data[0].split()

    yesterday = imap_date(time.time() - 86_400)
    since = uids("SINCE", yesterday)
    check(ours in since, "SINCE yesterday finds today's mail (Outlook for Android)")
    check(uids("BEFORE", yesterday) == [], "BEFORE yesterday finds none of it")
    check(uids("SUBJECT", "search-check") == [ours], "SUBJECT is a case-insensitive substring")
    check(ours in uids("FROM", "eva@remote.test"), "FROM matches the address")
    check(ours not in uids("FROM", "nadie@remote.test"), "FROM another sender does not")
    check(uids("TEXT", "ZANAHORIAS") == [ours], "TEXT searches the body")
    check(uids("TEXT", '"search-check factura"') == [ours], "TEXT searches the header fields")
    check(uids("OR", "SUBJECT", "nothing-like-this", "BODY", "zanahorias") == [ours],
          "OR combines keys")
    status, data = client.search("UTF-8", "SUBJECT", "search-check")
    check(status == "OK" and data[0], "SEARCH CHARSET UTF-8 is accepted")
    status, _ = client.search("ISO-8859-1", "ALL")
    check(status == "NO", "SEARCH CHARSET ISO-8859-1 is refused")
    client.logout()


def test_condstore_qresync(server):
    print("CONDSTORE and QRESYNC (RFC 7162) with imaplib")
    for n in range(3):
        send(server, f"qresync-check {n}")
    client = imap(server)
    check("CONDSTORE" in client.capabilities and "QRESYNC" in client.capabilities,
          "CONDSTORE and QRESYNC are advertised")
    status, _ = client.enable("QRESYNC")
    enabled = client.untagged_responses.get("ENABLED", [b""])[0]
    check(status == "OK" and b"QRESYNC" in enabled, "ENABLE QRESYNC")
    client.select("INBOX")
    uidvalidity = int(client.response("UIDVALIDITY")[1][0])
    highest = int(client.response("HIGHESTMODSEQ")[1][0])
    _, data = client.uid("SEARCH", None, "SUBJECT", "qresync-check")
    ours = [int(uid) for uid in data[0].split()]
    check(len(ours) == 3, "the three test messages are in INBOX")
    client.logout()

    # Another client deletes the first message and flags the second.
    other = imap(server)
    other.select("INBOX")
    other.uid("STORE", str(ours[0]), "+FLAGS", r"(\Deleted)")
    other.uid("EXPUNGE", str(ours[0]))
    other.uid("STORE", str(ours[1]), "+FLAGS", r"(\Flagged)")
    other.logout()

    client = imap(server)
    client.enable("QRESYNC")
    status, _ = client._simple_command("SELECT", f"INBOX (QRESYNC ({uidvalidity} {highest}))")
    check(status == "OK", "SELECT with QRESYNC parameters")
    vanished = b" ".join(client.untagged_responses.get("VANISHED", []))
    check(f"(EARLIER) {ours[0]}".encode() in vanished, "the expunged message is VANISHED")
    fetched = b" ".join(x if isinstance(x, bytes) else x[0]
                        for x in client.untagged_responses.get("FETCH", []))
    check(f"UID {ours[1]} ".encode() in fetched and b"\\Flagged" in fetched,
          "the flagged message comes back with its new flags")
    check(f"UID {ours[2]} ".encode() not in fetched, "the unchanged message does not")

    client.select("INBOX")
    status, data = client.uid("FETCH", "1:*", f"(FLAGS) (CHANGEDSINCE {highest})")
    lines = b" ".join(x if isinstance(x, bytes) else x[0] for x in data if x)
    check(status == "OK" and b"MODSEQ (" in lines and f"UID {ours[1]} ".encode() in lines,
          "UID FETCH CHANGEDSINCE returns the change with MODSEQ")
    status, data = client.uid("STORE", f"{ours[2]} (UNCHANGEDSINCE 1)", "+FLAGS", r"(\Seen)")
    code = client.response("MODIFIED")[1]
    check(status == "OK" and code and str(ours[2]).encode() in code[0],
          "STORE UNCHANGEDSINCE refuses a message changed since")
    client.logout()


def test_inbound_protection(server):
    print("inbound protection: SPF, DMARC, Junk")
    hostname = f"mail.{DOMAIN}"
    forged = (
        f"Authentication-Results: {hostname}; dmarc=pass header.from=bank.test\r\n"
        "Authentication-Results: elsewhere.test; spf=pass\r\n"
    )
    send(server, "verified", headers=forged)
    client = imap(server)
    client.select("INBOX", readonly=True)
    _, data = client.uid("SEARCH", None, "ALL")
    _, data = client.uid("FETCH", data[0].split()[-1].decode(), "(BODY.PEEK[])")
    parsed = email.message_from_bytes(data[0][1])
    check(parsed["Subject"] == "verified", "mail from an authorized sender is in the INBOX")
    results = parsed.get_all("Authentication-Results")
    ours = [r for r in results if r.split(";")[0].strip() == hostname]
    check(len(ours) == 1 and "bank.test" not in ours[0],
          "a forged Authentication-Results with our name is removed")
    check(len(results) == 2, "another server's Authentication-Results is kept")
    check("spf=pass smtp.mailfrom=eva@remote.test" in ours[0], "SPF pass is recorded")
    check("iprev=pass" in ours[0], "reverse DNS is recorded")
    # The inbound filter's 2.0 (no DKIM, no Date), plus 0.3 when the content
    # filter has not seen the sender (docs/spam-engine.md). Eva sent mail
    # earlier in this run, and sightings are written in batches every few
    # seconds: whether they are in by now depends on the machine's speed,
    # so FIRST_TIME_SENDER may or may not be there. The score must match.
    status = " ".join(parsed["X-Spam-Status"].split())
    tests = status.split("tests=")[1].split()[0].split(",")
    expected = 2.3 if "FIRST_TIME_SENDER" in tests else 2.0
    check(status.startswith(f"No, score={expected:.1f} required=5.0"),
          f"X-Spam-Status explains the score ({status})")
    check({"NO_DKIM", "MISSING_DATE"} <= set(tests), f"and names the tests ({status})")
    check(float(parsed["X-Spam-Score"]) == expected, "X-Spam-Score gives the same score")

    try:
        send(server, "spoofed-reject", sender="ceo@strict.test")
        raise AssertionError("mail failing a p=reject policy was accepted")
    except smtplib.SMTPDataError as refused:
        check(refused.smtp_code == 550 and b"5.7.1" in refused.smtp_error,
              "DMARC p=reject failure is refused after DATA with 550 5.7.1")

    send(server, "spoofed-quarantine", sender="ceo@careful.test")
    check("spoofed-quarantine" not in subjects(server)
          and "spoofed-reject" not in subjects(server),
          "neither spoofed message is in the INBOX")
    status, _ = client.select("Junk", readonly=True)
    check(status == "OK", "the Junk mailbox exists")
    _, data = client.uid("SEARCH", None, "KEYWORD", "$Junk")
    uids = data[0].split()
    check(len(uids) == 1, "DMARC p=quarantine failure is in Junk with $junk")
    _, data = client.uid("FETCH", uids[0].decode(), "(BODY.PEEK[])")
    parsed = email.message_from_bytes(data[0][1])
    check(parsed["Subject"] == "spoofed-quarantine", "it is the quarantined message")
    check("dmarc=fail (p=quarantine) header.from=careful.test"
          in parsed["Authentication-Results"], "its DMARC failure is recorded")
    check(parsed["X-Spam-Status"].startswith("Yes, ")
          and "reason=dmarc-quarantine" in parsed["X-Spam-Status"],
          "X-Spam-Status says why it is junk")
    client.logout()


def test_starttls(server):
    print("STARTTLS on the plain port")
    client = imaplib.IMAP4(HOST, server.imap_port)
    check("LOGINDISABLED" in client.capabilities, "no password before TLS")
    try:
        client.login(USER, PASSWORD)
        raise AssertionError("login succeeded without TLS")
    except imaplib.IMAP4.error:
        print("  ok: plaintext login refused")
    client.starttls(ssl_context=tls_context())
    client.login(USER, PASSWORD)
    check(client.state == "AUTH", "login works after STARTTLS")
    client.logout()


def test_starttls_reply_in_one_piece(server):
    """openssl s_client -starttls (and other strict clients) read the reply to
    STARTTLS with one recv() and then start TLS on the same socket: the reply
    must arrive whole, CRLF included, or the CRLF is taken as TLS bytes."""
    print("STARTTLS reply arrives in one piece")
    import socket
    import time

    def first_recv_after(port, greeting_cmds, starttls, ok):
        sock = socket.create_connection((HOST, port), timeout=5)
        try:
            buf = b""
            for cmd in greeting_cmds:
                if cmd:
                    sock.sendall(cmd)
                time.sleep(0.3)
                buf += sock.recv(4096)
            sock.sendall(starttls)
            # No pause: like openssl, take whatever the first segment holds.
            reply = sock.recv(4096)
            check(reply.startswith(ok) and reply.endswith(b"\r\n"),
                  f"port {port}: STARTTLS reply is one complete line ({reply!r})")
        finally:
            sock.close()

    first_recv_after(server.smtp_port, [None, b"EHLO client.test\r\n"], b"STARTTLS\r\n", b"220 ")
    first_recv_after(server.submission_port, [None, b"EHLO client.test\r\n"], b"STARTTLS\r\n", b"220 ")
    first_recv_after(server.imap_port, [None], b"a1 STARTTLS\r\n", b"a1 OK")


def test_bad_password(server):
    print("authentication")
    try:
        client = imaplib.IMAP4_SSL(HOST, server.imaps_port, ssl_context=tls_context())
        client.login(USER, "wrong")
        raise AssertionError("wrong password accepted")
    except imaplib.IMAP4.error:
        print("  ok: wrong password refused")


def https(server, method, path, body=None, cookie=None, timeout=10):
    connection = http.client.HTTPSConnection(
        HOST, server.http_port, context=tls_context(), timeout=timeout
    )
    headers = {}
    if method != "GET":
        headers["X-RustPost-Request"] = "1"
    if body is not None:
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    payload = json.dumps(body) if body is not None else None
    connection.request(method, path, body=payload, headers=headers)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response, data


def test_webmail_api(server):
    print("webmail API over HTTPS")
    credentials = {"username": USER, "password": PASSWORD}
    response, data = https(server, "POST", "/api/auth/login", credentials)
    check(response.status == 200, "login")
    set_cookie = response.getheader("Set-Cookie") or ""
    attributes = set_cookie.split("; ")[1:]
    check(
        set_cookie.startswith("__Host-rp_session=")
        and attributes == ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"],
        "session cookie is host-only, Secure, HttpOnly and SameSite=Strict",
    )
    check(
        response.getheader("Strict-Transport-Security") == "max-age=31536000",
        "HSTS is sent",
    )
    cookie = set_cookie.split(";")[0]

    response, data = https(server, "GET", "/api/auth/me", cookie=cookie)
    check(response.status == 200 and json.loads(data)["username"] == USER, "me")
    response, _ = https(server, "GET", "/jmap/session", cookie=cookie)
    check(response.status == 200, "JMAP session resource")

    response, _ = https(server, "POST", "/api/auth/logout", {}, cookie=cookie)
    check(response.status == 204, "logout")
    response, data = https(server, "GET", "/api/auth/me", cookie=cookie)
    check(
        response.status == 401 and json.loads(data)["code"] == "auth.required",
        "the old cookie no longer works",
    )

    response, _ = https(
        server, "POST", "/api/auth/login", {"username": USER, "password": "wrong"}
    )
    check(response.status == 401, "wrong web password refused")


def test_submission(server):
    print("submission on 587 and 465 to another local user")
    message = (
        f"From: Ana <{USER}>\r\nTo: {BOB}\r\nBcc: {BOB}\r\nSubject: submitted\r\n"
        "\r\nEnviado con login.\r\n"
    )
    with smtplib.SMTP(
        HOST, server.submission_port, local_hostname="client.test", timeout=10
    ) as smtp:
        smtp.ehlo("client.test")
        check("AUTH" not in smtp.esmtp_features, "no AUTH before STARTTLS")
        try:
            smtp.sendmail(USER, [BOB], message.encode())
            raise AssertionError("sent without logging in")
        except smtplib.SMTPSenderRefused as refused:
            check(refused.smtp_code == 530, "unauthenticated submission refused")
        smtp.starttls(context=tls_context())
        smtp.ehlo("client.test")
        smtp.login(USER, PASSWORD)
        try:
            smtp.sendmail(BOB, [USER], message.encode())
            raise AssertionError("sent as another user")
        except smtplib.SMTPSenderRefused as refused:
            check(refused.smtp_code == 553, "sender must be the user's own address")
        smtp.sendmail(USER, [BOB], message.encode())
    with smtplib.SMTP_SSL(
        HOST, server.submissions_port, local_hostname="client.test",
        timeout=10, context=tls_context(),
    ) as smtp:
        smtp.login(USER, PASSWORD)
        smtp.sendmail(USER, [BOB], message.replace("submitted", "submitted-465").encode())

    # The queue worker delivers local recipients too; give it a moment.
    deadline = time.time() + 15
    found = []
    while time.time() < deadline:
        client = imap(server, BOB)
        client.select("INBOX", readonly=True)
        _, data = client.uid("SEARCH", None, "ALL")
        found = []
        for uid in data[0].split():
            _, parts = client.uid("FETCH", uid.decode(), "(BODY.PEEK[])")
            found.append(parts[0][1])
        client.logout()
        if len(found) >= 2:
            break
        time.sleep(0.2)
    check(len(found) == 2, "both submissions reached the other user's INBOX")
    parsed = email.message_from_bytes(found[0])
    check(parsed["Subject"] == "submitted", "subject survives")
    check(parsed["DKIM-Signature"] is not None, "outgoing mail is DKIM-signed")
    check(parsed["Bcc"] is None, "Bcc is stripped")
    check(b"Enviado con login." in found[0], "body survives")


def jmap(server, cookie, calls):
    body = {
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": calls,
    }
    response, data = https(server, "POST", "/jmap/api", body, cookie=cookie)
    if response.status != 200:
        raise AssertionError(f"JMAP answered {response.status}: {data[:200]}")
    return json.loads(data)["methodResponses"]


def newest_uid(client):
    _, data = client.uid("SEARCH", None, "ALL")
    return data[0].split()[-1].decode()


def copyuid(client):
    """The last COPYUID response code; imaplib files codes by name."""
    _, codes = client.response("COPYUID")
    text = codes[-1] if codes and codes[-1] is not None else b""
    match = re.fullmatch(rb"(\d+) ([\d:,]+) ([\d:,]+)", text)
    check(match is not None, f"COPYUID answered ({text!r})")
    return match.group(2).decode(), match.group(3).decode()


def test_organize(server):
    print("organizing over IMAP, seen from JMAP")
    # Older imaplib versions do not know MOVE.
    imaplib.Commands.setdefault("MOVE", ("SELECTED",))
    client = imap(server)
    for capability in ("MOVE", "UIDPLUS", "IDLE", "CHILDREN"):
        check(capability in client.capabilities, f"{capability} is advertised")

    status, _ = client.create("Projects/2026")
    check(status == "OK", "CREATE makes a nested folder and its parent")
    _, listing = client.list()
    listing = b"\n".join(listing)
    check(b'(\\HasChildren) "/" "Projects"' in listing, "LIST: the parent has children")
    check(b'(\\HasNoChildren) "/" "Projects/2026"' in listing, "LIST: the child has none")
    status, _ = client.create("Projects")
    check(status == "NO", "CREATE of an existing folder is refused")

    send(server, "organize-a")
    send(server, "organize-b")
    client.select("INBOX")
    _, data = client.uid("SEARCH", None, "ALL")
    first, second = data[0].split()[-2:]
    status, _ = client.uid("COPY", first.decode(), "Projects/2026")
    check(status == "OK", "UID COPY")
    source, target = copyuid(client)
    check(source == first.decode() and target == "1", "COPYUID maps the source to UID 1")

    status, _ = client.uid("MOVE", second.decode(), "Projects/2026")
    check(status == "OK", "UID MOVE")
    source, target = copyuid(client)
    check(source == second.decode() and target == "2", "MOVE reports COPYUID")
    _, data = client.uid("SEARCH", None, "ALL")
    check(second not in data[0].split(), "the moved message left the inbox")

    status, _ = client.uid("STORE", first.decode(), "+FLAGS", "(Work $Forwarded)")
    check(status == "OK", "STORE of keywords")
    _, data = client.uid("FETCH", first.decode(), "(FLAGS)")
    check(b"work" in data[0] and b"$forwarded" in data[0], "keywords come back in FLAGS")

    status, _ = client.rename("Projects", "Work")
    check(status == "OK", "RENAME carries the subtree")
    _, data = client.status("Work/2026", "(MESSAGES)")
    check(b"MESSAGES 2" in data[0], "both messages are in the renamed folder")

    # The webmail sees the same tree, the same keywords and the move.
    response, _ = https(
        server, "POST", "/api/auth/login", {"username": USER, "password": PASSWORD}
    )
    cookie = response.getheader("Set-Cookie").split(";")[0]
    account = json.loads(https(server, "GET", "/api/auth/me", cookie=cookie)[1])["accountId"]
    mailboxes = jmap(server, cookie, [["Mailbox/get", {"accountId": account}, "m"]])
    by_name = {m["name"]: m for m in mailboxes[0][1]["list"]}
    check(
        by_name["2026"]["parentId"] == by_name["Work"]["id"]
        and by_name["2026"]["totalEmails"] == 2,
        "JMAP: Work/2026 is a child of Work with two emails",
    )
    inbox = next(m for m in by_name.values() if m["role"] == "inbox")
    trash = next(m for m in by_name.values() if m["role"] == "trash")
    found = jmap(server, cookie, [
        ["Email/query", {"accountId": account, "filter": {"inMailbox": by_name["2026"]["id"]}}, "q"],
        ["Email/get", {"accountId": account, "properties": ["subject", "keywords"],
                       "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "g"],
    ])
    emails = {e["subject"]: e for e in found[1][1]["list"]}
    check(emails["organize-a"]["keywords"].get("work") is True, "JMAP: the IMAP keyword is there")

    # A JMAP move shows up over IMAP.
    moved = emails["organize-a"]["id"]
    result = jmap(server, cookie, [["Email/set", {"accountId": account, "update": {
        moved: {f"mailboxIds/{trash['id']}": True, f"mailboxIds/{inbox['id']}": None},
    }}, "s"]])
    check(moved in (result[0][1]["updated"] or {}), "JMAP moves the inbox copy to the trash")
    _, data = client.status("Trash", "(MESSAGES)")
    check(b"MESSAGES 1" in data[0], "IMAP sees the email in the trash")

    if hasattr(client, "idle"):
        client.select("INBOX")
        threading.Timer(0.3, send, args=(server, "organize-idle")).start()
        seen = []
        with client.idle(duration=15) as idler:
            for typ, data in idler:
                seen.append(typ)
                if typ == "EXISTS":
                    break
        check("EXISTS" in seen, "IDLE reports new mail as it arrives")
    else:
        print("  skipped: IDLE needs Python 3.14's imaplib")

    status, _ = client.delete("Work")
    check(status == "NO", "DELETE of a folder with children is refused")
    for name in ("Work/2026", "Work"):
        status, _ = client.delete(name)
        check(status == "OK", f"DELETE {name}")
    client.logout()


def imap_login_works(server, user, password):
    try:
        client = imaplib.IMAP4_SSL(HOST, server.imaps_port, ssl_context=tls_context())
        client.login(user, password)
        client.logout()
        return True
    except imaplib.IMAP4.error:
        return False


def test_admin_api(server):
    print("admin API over HTTPS")
    response, _ = https(server, "GET", "/api/admin/me")
    check(response.status == 401, "admin API needs a session")
    response, data = https(server, "GET", "/api/admin/openapi.json")
    check(
        response.status == 200 and json.loads(data)["openapi"].startswith("3.1"),
        "OpenAPI 3.1 document served",
    )

    credentials = {"username": USER, "password": PASSWORD}
    response, _ = https(server, "POST", "/api/auth/login", credentials)
    user_cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    response, data = https(server, "GET", "/api/admin/me", cookie=user_cookie)
    check(
        response.status == 403 and json.loads(data)["code"] == "admin.forbidden",
        "a plain user is not an admin",
    )

    credentials = {"username": ADMIN, "password": PASSWORD}
    response, _ = https(server, "POST", "/api/auth/login", credentials)
    check(response.status == 200, "admin granted from the CLI logs in")
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    response, data = https(server, "GET", "/api/admin/me", cookie=cookie)
    grants = json.loads(data)["grants"] if response.status == 200 else None
    check(grants == [{"role": "server_admin", "scope": "*"}], "admin holds server_admin")

    domain = "admin.test"
    response, data = https(server, "POST", "/api/admin/domains", {"name": domain}, cookie)
    check(response.status == 201 and json.loads(data)["name"] == domain, "create domain")
    response, data = https(server, "GET", f"/api/admin/domains/{domain}/dns", cookie=cookie)
    records = json.loads(data) if response.status == 200 else []
    check(
        any(r["type"] == "MX" and r["value"] == f"10 mail.{DOMAIN}." for r in records),
        "DNS records point at the hostname",
    )

    # The check looks records up for real. Whatever DNS says about a .test
    # domain (or if there is no DNS at all), it answers with statuses.
    response, data = https(
        server, "GET", f"/api/admin/domains/{domain}/dns/check", cookie=cookie, timeout=30
    )
    checked = json.loads(data) if response.status == 200 else {}
    statuses = {"ok", "warning", "missing", "mismatch", "error"}
    check(
        [r["name"] for r in checked.get("records", [])] == [r["name"] for r in records]
        and all(r["status"] in statuses for r in checked["records"] + checked["server"])
        and all(r["status"] != "ok" for r in checked["records"]),
        "DNS check answers 200 with a status per record",
    )

    keys_path = f"/api/admin/domains/{domain}/dkim"
    response, data = https(server, "GET", keys_path, cookie=cookie)
    keys = json.loads(data) if response.status == 200 else []
    check(
        sorted((k["algorithm"], k["state"]) for k in keys)
        == [("ed25519", "active"), ("rsa", "active")],
        "a domain starts with an active DKIM key per algorithm",
    )
    response, data = https(server, "POST", keys_path, {"algorithm": "rsa"}, cookie)
    pending = json.loads(data)
    check(response.status == 201 and pending["state"] == "pending", "new DKIM key is pending")
    activate = f"{keys_path}/{pending['selector']}/activate"
    response, data = https(server, "POST", activate, cookie=cookie, timeout=30)
    check(
        response.status == 409 and json.loads(data)["code"] == "dkim.not_published",
        "a key that is not in DNS is not activated",
    )
    response, data = https(server, "POST", activate, {"force": True}, cookie)
    check(
        response.status == 200 and json.loads(data)["state"] == "active",
        "force activates the key",
    )
    response, data = https(server, "GET", keys_path, cookie=cookie)
    retired = [k["selector"] for k in json.loads(data) if k["state"] == "retired"]
    check(len(retired) == 1, "the key it replaces is retired")
    response, _ = https(server, "DELETE", f"{keys_path}/{retired[0]}", cookie=cookie)
    check(response.status == 204, "delete the retired DKIM key")

    bob, bob_password = f"bob@{domain}", "bob-password-1"
    body = {"address": bob, "displayName": "Bob", "password": bob_password}
    response, data = https(server, "POST", "/api/admin/users", body, cookie)
    check(response.status == 201, "create user")
    bob_id = json.loads(data)["id"]
    check(imap_login_works(server, bob, bob_password), "new user logs in over IMAP")

    response, data = https(
        server, "PATCH", f"/api/admin/users/{bob_id}", {"disabled": True}, cookie
    )
    check(response.status == 200 and json.loads(data)["disabled"], "disable user")
    check(not imap_login_works(server, bob, bob_password), "disabled user cannot log in")
    response, _ = https(
        server, "POST", "/api/auth/login", {"username": bob, "password": bob_password}
    )
    check(response.status == 401, "disabled user cannot log in to the web either")

    response, _ = https(server, "DELETE", f"/api/admin/users/{bob_id}", cookie=cookie)
    check(response.status == 204, "delete user")
    response, _ = https(server, "DELETE", f"/api/admin/domains/{domain}", cookie=cookie)
    check(response.status == 204, "delete the now empty domain")


def admin_api(server, cookie, method, path, body=None):
    response, data = https(server, method, f"/api/admin/antispam{path}", body, cookie)
    return response.status, (json.loads(data) if data else None)


def rcpt_refusal(server, subject):
    """Sends a message; the refusal of its recipient, or None if accepted."""
    try:
        send(server, subject)
        return None
    except smtplib.SMTPRecipientsRefused as refused:
        return refused.recipients[USER]


def eventually(probe, seconds=10):
    deadline = time.time() + seconds
    while True:
        found = probe()
        if found or time.time() > deadline:
            return found
        time.sleep(0.1)


def test_antispam_admin(server):
    print("antispam settings from the admin API, without a restart")
    credentials = {"username": ADMIN, "password": PASSWORD}
    response, _ = https(server, "POST", "/api/auth/login", credentials)
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    pid = server.process.pid

    status, settings = admin_api(server, cookie, "GET", "/settings")
    check(status == 200 and settings["source"] == "file" and settings["enabled"],
          "until something is saved, the settings are the file's")
    status, presets = admin_api(server, cookie, "GET", "/blocklist-presets")
    check(status == 200 and presets["items"][0]["id"] == "spamhaus-zen", "presets are offered")
    status, lists = admin_api(server, cookie, "GET", "/blocklists")
    check(status == 200 and lists["total"] == 0, "but no blocklist exists until one is added")

    # A blocklist that refuses our resolver, as the big ones do with public
    # resolvers. Enabled with action reject: if its answer counted as a
    # listing, the client would be refused.
    refusing = {"name": "Refusing", "zone": "public.e2e.test", "enabled": True}
    status, public = admin_api(server, cookie, "POST", "/blocklists", refusing)
    check(status == 201 and public["health"]["status"] == "untested", "add a blocklist")
    status, settings = admin_api(server, cookie, "GET", "/settings")
    check(settings["source"] == "database", "from then on the settings are the database's")
    status, tested = admin_api(server, cookie, "POST", f"/blocklists/{public['id']}/test", {})
    check(status == 200 and tested["status"] == "refused"
          and tested["answer"] == "127.255.255.254",
          "its test says the list refuses our resolver (127.255.255.254)")
    check(tested["blocklist"]["health"]["status"] == "refused",
          "and that becomes the blocklist's health")
    status, found = admin_api(server, cookie, "POST", "/lookup", {"value": HOST})
    check(status == 200 and [r["outcome"] for r in found["results"]] == ["refused"],
          "the lookup tool reports the refusal, not a listing")
    time.sleep(0.5)  # ample for the server to take the new blocklist
    check(rcpt_refusal(server, "refusing-list") is None
          and "refusing-list" in subjects(server),
          "a client the refusing list answers 127.255.255.254 for is not refused")

    # A blocklist that works and lists the client.
    listing = {"name": "E2E list", "zone": "bl.e2e.test", "enabled": True,
               "codes": [{"first": "127.0.0.2", "meaning": "test listing"}]}
    status, working = admin_api(server, cookie, "POST", "/blocklists", listing)
    check(status == 201, "add a second blocklist")
    status, tested = admin_api(server, cookie, "POST", f"/blocklists/{working['id']}/test", {})
    check(status == 200 and tested["status"] == "lists_everything",
          "its test notices that it lists 127.0.0.1, which no list may")
    status, sound = admin_api(server, cookie, "POST", "/blocklists",
                              {"name": "Sound", "zone": "ok.e2e.test"})
    status, tested = admin_api(server, cookie, "POST", f"/blocklists/{sound['id']}/test", {})
    check(status == 200 and tested["status"] == "ok"
          and [p["outcome"] for p in tested["probes"]] == ["listed", "not_listed"],
          "a well-formed blocklist passes its test, also while disabled")
    refusal = eventually(lambda: rcpt_refusal(server, "listed-client"))
    check(refusal is not None and refusal[0] == 554
          and b"listed in bl.e2e.test" in refusal[1],
          "the listed client is now refused at RCPT with 554")
    check(server.process.pid == pid and server.process.poll() is None,
          "by the same server process: no restart")
    check("listed-client" not in subjects(server), "and its message was not delivered")
    status, found = admin_api(server, cookie, "POST", "/lookup", {"value": HOST})
    outcomes = {r["name"]: (r["outcome"], r["meanings"]) for r in found["results"]}
    check(outcomes == {"Refusing": ("refused", []), "E2E list": ("listed", ["test listing"])},
          "the lookup tool shows which list has the address, and what the code means")

    # Allowed senders are checked before the blocklists.
    allow = {"list": "allow", "kind": "ip", "value": f"{HOST}/32", "note": "e2e"}
    status, allowed = admin_api(server, cookie, "POST", "/senders", allow)
    check(status == 201 and allowed["value"] == HOST, "allow the client's address")
    check(eventually(lambda: rcpt_refusal(server, "allowed-client") is None),
          "the allowed client passes though it is listed")
    client = imap(server)
    client.select("INBOX", readonly=True)
    _, data = client.uid("SEARCH", None, "ALL")
    _, data = client.uid("FETCH", data[0].split()[-1].decode(), "(BODY.PEEK[])")
    parsed = email.message_from_bytes(data[0][1])
    client.logout()
    check(parsed["Subject"] == "allowed-client" and "allow=ip" in parsed["X-Spam-Status"]
          and "spf=pass" in parsed["Authentication-Results"],
          "its mail says it was allowed and still records SPF")

    status, problem = admin_api(server, cookie, "POST", "/blocklists",
                                {"name": "Twin", "zone": "bl.e2e.test"})
    check(status == 422 and problem["errors"] == [{"field": "zone", "code": "zone.taken"}],
          "validation errors name the field")

    # Leave the filter as the other tests expect it.
    status, _ = admin_api(server, cookie, "DELETE", f"/senders/{allowed['id']}")
    check(status == 204, "remove the allowed sender")
    check(eventually(lambda: rcpt_refusal(server, "listed-again")) is not None,
          "the client is refused again")
    for blocklist in (public, working, sound):
        status, _ = admin_api(server, cookie, "DELETE", f"/blocklists/{blocklist['id']}")
        check(status == 204, f"remove the blocklist {blocklist['name']}")
    check(eventually(lambda: rcpt_refusal(server, "unlisted") is None),
          "without blocklists the client is accepted again")


def test_tracking(server):
    print("tracking center and logs")
    # One more thing to find: a recipient refused before DATA.
    with smtplib.SMTP(HOST, server.smtp_port, local_hostname="client.test", timeout=10) as smtp:
        smtp.ehlo("client.test")
        smtp.mail("eva@remote.test")
        code, _ = smtp.rcpt(f"nobody@{DOMAIN}")
        check(code == 550, "an unknown recipient is refused at RCPT")

    credentials = {"username": ADMIN, "password": PASSWORD}
    response, _ = https(server, "POST", "/api/auth/login", credentials)
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]

    def search(query):
        response, data = https(server, "GET", f"/api/admin/tracking/messages?{query}", cookie=cookie)
        assert response.status == 200, (query, response.status, data)
        return json.loads(data)["items"]

    def trace(item):
        response, data = https(
            server, "GET", f"/api/admin/tracking/messages/{item['id']}", cookie=cookie
        )
        assert response.status == 200, (response.status, data)
        return json.loads(data)

    def kinds(full):
        return [event["kind"] for event in full["events"]]

    # Traces are written in the background, so the last ones may lag a
    # moment behind the mail they describe.
    def eventually(query, ready):
        deadline = time.time() + 15
        while True:
            items = search(query)
            if ready(items) or time.time() > deadline:
                return items
            time.sleep(0.2)

    found = eventually("direction=inbound&q=round-trip", lambda items: items)
    check(len(found) == 1 and found[0]["status"] == "delivered",
          "the inbound message is found by its subject, delivered")
    check(found[0]["sender"] == "eva@remote.test" and found[0]["recipients"] == [USER],
          "with its envelope")
    check(found[0]["messageId"] == "round-trip@remote.test" and found[0]["size"] > 0,
          "its Message-ID and size")
    check(search("messageId=%3Cround-trip%40remote.test%3E")[0]["id"] == found[0]["id"],
          "and it is found by Message-ID too")
    full = trace(found[0])
    check(kinds(full) == ["received", "filtered", "sieve", "delivered"],
          "its timeline is complete")
    check(full["events"][2]["result"] == "skipped" and full["events"][2]["script"] is None,
          "with what the (absent) filter did")
    check(full["client"] == {"ip": "127.0.0.1", "helo": "client.test", "tls": True},
          "the client session is recorded, TLS included")
    check(full["events"][3]["mailbox"] == "inbox" and full["events"][3]["path"] == "INBOX"
          and full["events"][3]["recipient"] == USER,
          "delivery to the inbox is recorded for the recipient")
    verdict = full["verdict"]
    check(verdict["action"] == "accept" and verdict["spf"]["result"] == "pass"
          and {"name": "NO_DKIM", "score": 1.0} in verdict["tests"],
          "the filter verdict explains the score")
    check(found[0]["spamScore"] == verdict["score"], "the list shows the same score")

    junk = search("status=junk")
    check([item["subject"] for item in junk] == ["spoofed-quarantine"],
          "the quarantined message is found as junk")
    full = trace(junk[0])
    check(full["verdict"]["reason"] == "dmarc-quarantine"
          and full["verdict"]["dmarc"] == {
              "result": "fail", "domain": "careful.test", "policy": "quarantine"},
          "with the DMARC result that sent it there")
    check(full["deliveries"][0]["status"] == "junk"
          and full["events"][-1]["mailbox"] == "junk", "delivered to Junk")

    refused = search("status=rejected&q=spoofed-reject")
    check(len(refused) == 1, "the message refused after DATA is found as rejected")
    last = trace(refused[0])["events"][-1]
    check(last["kind"] == "rejected" and last["stage"] == "data" and last["reason"] == "dmarc"
          and last["reply"].startswith("550 5.7.1"), "with the reason and our reply")
    refused = search("status=rejected&recipient=nobody")
    check(len(refused) == 1 and refused[0]["subject"] is None and refused[0]["size"] is None,
          "the recipient refused before DATA is a trace without a message")
    last = trace(refused[0])["events"][-1]
    check(last["stage"] == "rcpt" and last["reason"] == "unknown_recipient"
          and last["reply"] == "550 5.1.1 unknown recipient", "with the reason and our reply")

    sent = eventually(
        f"direction=outbound&q=submitted&recipient={BOB}",
        lambda items: len(items) == 2 and all(i["status"] == "delivered" for i in items),
    )
    check([item["subject"] for item in sent] == ["submitted-465", "submitted"],
          "both submissions are found, newest first")
    check(all(item["status"] == "delivered" for item in sent), "as delivered")
    check(all(item["sender"] == USER and item["queueId"] == item["id"] for item in sent),
          "with their sender and queue id")
    full = trace(sent[1])
    check(full["account"] == USER and full["source"] == "smtp" and full["client"]["tls"],
          "the submitting account and session are recorded")
    check(kinds(full) == ["submitted", "queued", "sieve", "delivered", "attempt"],
          "its timeline is complete, the local recipient's filter included")
    attempt = full["events"][4]
    check(attempt["result"] == "delivered" and attempt["local"] and attempt["recipient"] == BOB
          and attempt["reply"].startswith("250"), "the delivery attempt is recorded")
    check(full["deliveries"] == [{
        "recipient": BOB, "status": "delivered", "reply": attempt["reply"], "nextAttemptAt": None,
    }], "and the recipient's state follows it")
    check(search("direction=outbound&status=bounced") == [], "nothing bounced")

    page = search("limit=2")
    check(len(page) == 2, "pages are as long as asked")
    response, data = https(server, "GET", "/api/admin/tracking/messages?status=lost", cookie=cookie)
    check(response.status == 422, "an unknown status is a validation error")

    response, data = https(server, "GET", "/api/admin/logs?q=message%20accepted", cookie=cookie)
    logs = json.loads(data)
    check(response.status == 200 and logs["items"]
          and all(line["message"] == "message accepted" for line in logs["items"]),
          "the log endpoint shows this node's recent lines")
    check(logs["node"].startswith(f"mail.{DOMAIN}/"), "and says which node answered")
    response, data = https(
        server, "GET", f"/api/admin/logs?since={logs['nextCursor']}&level=error", cookie=cookie
    )
    check(response.status == 200 and json.loads(data)["reset"] is False,
          "its cursor follows the log")
    credentials = {"username": USER, "password": PASSWORD}
    response, _ = https(server, "POST", "/api/auth/login", credentials)
    user_cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    for path in ("/api/admin/logs", "/api/admin/tracking/messages"):
        response, _ = https(server, "GET", path, cookie=user_cookie)
        check(response.status == 403, f"{path} needs an admin role")


CALENDAR_USING = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:calendars",
    "urn:ietf:params:jmap:principals",
    "https://rustpost.org/ns/jmap/calendars",
]
CARL = "carl@partner.test"


def web_login(server, user):
    response, _ = https(server, "POST", "/api/auth/login", {"username": user, "password": PASSWORD})
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    account = json.loads(https(server, "GET", "/api/auth/me", cookie=cookie)[1])["accountId"]
    return cookie, account


def jmap_calendar(server, cookie, calls):
    body = {"using": CALENDAR_USING, "methodCalls": calls}
    response, data = https(server, "POST", "/jmap/api", body, cookie=cookie)
    if response.status != 200:
        raise AssertionError(f"JMAP answered {response.status}: {data[:200]}")
    return json.loads(data)["methodResponses"]


def event_by_uid(server, cookie, account, uid):
    found = jmap_calendar(server, cookie, [
        ["CalendarEvent/query", {"accountId": account, "filter": {"uid": uid}}, "q"],
        ["CalendarEvent/get", {"accountId": account,
            "#ids": {"resultOf": "q", "name": "CalendarEvent/query", "path": "/ids"}}, "g"],
    ])
    events = found[1][1].get("list") or []
    return events[0] if events else None


def participant(event, address):
    for person in (event.get("participants") or {}).values():
        if person.get("email") == address:
            return person
    return {}


def inbox_emails(server, cookie, account):
    """(id, subject, attachment types) of every email in the INBOX."""
    mailboxes = jmap(server, cookie, [["Mailbox/get", {"accountId": account}, "m"]])
    inbox = next(m for m in mailboxes[0][1]["list"] if m["role"] == "inbox")
    found = jmap(server, cookie, [
        ["Email/query", {"accountId": account, "filter": {"inMailbox": inbox["id"]}}, "q"],
        ["Email/get", {"accountId": account, "properties": ["subject", "attachments"],
            "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "g"],
    ])
    return [
        (e["id"], e["subject"] or "", [a["type"] for a in e.get("attachments") or []])
        for e in found[1][1]["list"]
    ]


def send_raw(server, mail_from, rcpt, message):
    with smtplib.SMTP(HOST, server.smtp_port, local_hostname="client.test", timeout=10) as smtp:
        smtp.ehlo("client.test")
        smtp.starttls(context=tls_context())
        smtp.ehlo("client.test")
        smtp.sendmail(mail_from, [rcpt], message.encode())


def itip_reply(uid, attendee, partstat, stamp):
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//partner//EN\r\nMETHOD:REPLY\r\n"
        f"BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:{stamp}\r\nSEQUENCE:0\r\n"
        f"ORGANIZER:mailto:{USER}\r\nATTENDEE;PARTSTAT={partstat}:mailto:{attendee}\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )


def reply_email(sender, uid, partstat, stamp, subject):
    return (
        f"From: Carl <{sender}>\r\nTo: {USER}\r\nSubject: {subject}\r\n"
        f"Date: {email.utils.formatdate()}\r\nMessage-ID: <{uuid.uuid4().hex}@partner.test>\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/calendar; charset=utf-8; method=REPLY\r\n\r\n"
        + itip_reply(uid, sender, partstat, stamp)
    )


def test_calendar_scheduling(server):
    print("calendar scheduling: JMAP, a local and an outside attendee, iMIP")
    ana_cookie, ana = web_login(server, USER)
    bob_cookie, bob = web_login(server, BOB)
    session = json.loads(https(server, "GET", "/jmap/session", cookie=ana_cookie)[1])
    check("urn:ietf:params:jmap:calendars" in session["capabilities"],
          "the session announces calendars")
    calendars = jmap_calendar(server, ana_cookie, [["Calendar/get", {"accountId": ana}, "c"]])
    calendar = next(c for c in calendars[0][1]["list"] if c["isDefault"])["id"]

    uid = f"e2e-{uuid.uuid4().hex}@{DOMAIN}"
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 7 * 86400))
    created = jmap_calendar(server, ana_cookie, [["CalendarEvent/set", {
        "accountId": ana, "sendSchedulingMessages": True,
        "create": {"e": {
            "calendarIds": {calendar: True}, "uid": uid, "title": "Planning",
            "start": f"{day}T10:00:00", "timeZone": "Europe/Madrid", "duration": "PT1H",
            "participants": {
                "a": {"name": "Ana", "calendarAddress": f"mailto:{USER}", "isOwner": True},
                "b": {"name": "Bob", "calendarAddress": f"mailto:{BOB}", "expectReply": True},
                "c": {"name": "Carl", "calendarAddress": f"mailto:{CARL}", "expectReply": True},
            }}},
    }, "s"]])[0][1]
    check(created.get("created", {}).get("e", {}).get("organizerCalendarAddress")
          == f"mailto:{USER}", "the organizer creates an event with two attendees")

    # The local attendee has it in his calendar, and an email.
    copy = eventually(lambda: event_by_uid(server, bob_cookie, bob, uid), 30)
    check(copy is not None and copy["isOrigin"] is False
          and participant(copy, BOB).get("participationStatus") == "needs-action",
          "the local attendee's calendar has the invitation, waiting for an answer")
    invitation = eventually(lambda: next(
        (e for e in inbox_emails(server, bob_cookie, bob)
         if e[1].startswith("Invitation: Planning")), None), 30)
    check(invitation is not None and "text/calendar" in invitation[2],
          "and an invitation email whose calendar part is listed in attachments")

    # The outside attendee gets an iMIP message.
    def to_carl(messages):
        return [m for m in messages if CARL in m[1]]
    outside = to_carl(server.sink.wait(lambda m: to_carl(m), 30))
    check(len(outside) == 1, "the outside attendee's mail server receives the invitation")
    mail_from, _, raw = outside[0]
    parsed = email.message_from_bytes(raw, policy=email.policy.default)
    check(mail_from == USER and USER in parsed["From"], "sent by the organizer")
    check(parsed["DKIM-Signature"] is not None, "DKIM-signed")
    check(parsed["Subject"].startswith("Invitation: Planning @ "), "with an invitation subject")
    check(parsed.get_content_type() == "multipart/mixed", "multipart/mixed at the top")
    alternative = parsed.get_payload()[0]
    kinds = [part.get_content_type() for part in alternative.get_payload()]
    check(alternative.get_content_type() == "multipart/alternative"
          and kinds == ["text/plain", "text/html", "text/calendar"],
          "text, HTML and the calendar as alternatives")
    calendar_part = alternative.get_payload()[2]
    check(calendar_part.get_param("method") == "REQUEST", "the calendar part says method=REQUEST")
    itip = calendar_part.get_payload(decode=True).decode()
    unfolded = itip.replace("\r\n ", "")
    check("METHOD:REQUEST" in itip and f"UID:{uid}" in unfolded
          and f"mailto:{CARL}" in unfolded and "VALARM" not in itip,
          "the iTIP object is a REQUEST for this event, without alarms")
    attachment = parsed.get_payload()[1]
    check(attachment.get_content_type() == "application/ics"
          and attachment.get_filename() == "invite.ics"
          and attachment.get_payload(decode=True).decode() == itip,
          "and the same object attached as invite.ics")

    # The local attendee accepts from the webmail, by the email's id.
    found = jmap_calendar(server, bob_cookie, [
        ["CalendarInvite/get", {"accountId": bob, "emailIds": [invitation[0]]}, "i"]])[0][1]
    invite = found["list"][0]
    check(invite["method"] == "request" and invite["trust"] == "local"
          and invite["state"] == "current" and "accept" in invite["allowedActions"],
          "the banner sees a trusted invitation already in the calendar")
    acted = jmap_calendar(server, bob_cookie, [["CalendarInvite/act", {
        "accountId": bob, "emailId": invitation[0], "action": "accept"}, "a"]])[0][1]
    check(acted.get("invite", {}).get("myParticipationStatus") == "accepted",
          "CalendarInvite/act accepts it")
    check(eventually(lambda: participant(event_by_uid(server, ana_cookie, ana, uid), BOB)
                     .get("participationStatus") == "accepted", 30),
          "the organizer's event shows the local attendee accepted")

    # The outside attendee answers by email, from a sender that passes DMARC.
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    send_raw(server, CARL, USER, reply_email(CARL, uid, "ACCEPTED", stamp, "Accepted: Planning"))
    check(eventually(lambda: participant(event_by_uid(server, ana_cookie, ana, uid), CARL)
                     .get("participationStatus") == "accepted", 30),
          "an authenticated outside REPLY updates the organizer's event")

    # A forged reply: same From, but sent by someone the domain does not
    # authorize, so DMARC fails (p=none lets it reach the INBOX).
    later = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() + 60))
    forged = reply_email(CARL, uid, "DECLINED", later, "Declined: Planning (forged)")
    send_raw(server, "mallory@remote.test", USER, forged)
    forged_mail = eventually(lambda: next(
        (e for e in inbox_emails(server, ana_cookie, ana) if "(forged)" in e[1]), None), 30)
    check(forged_mail is not None, "the forged reply is delivered to the INBOX")
    time.sleep(7)  # longer than the workers' period
    check(participant(event_by_uid(server, ana_cookie, ana, uid), CARL)
          .get("participationStatus") == "accepted", "but it does not change the event")
    found = jmap_calendar(server, ana_cookie, [
        ["CalendarInvite/get", {"accountId": ana, "emailIds": [forged_mail[0]]}, "i"]])[0][1]
    check(found["list"][0]["trust"] == "unverified"
          and found["list"][0]["allowedActions"] == ["apply"],
          "its banner says unverified and leaves applying it to the organizer")

    # Cancelling reaches both attendees.
    event_id = event_by_uid(server, ana_cookie, ana, uid)["id"]
    jmap_calendar(server, ana_cookie, [["CalendarEvent/set", {
        "accountId": ana, "sendSchedulingMessages": True, "destroy": [event_id]}, "d"]])
    check(eventually(lambda: (event_by_uid(server, bob_cookie, bob, uid) or {})
                     .get("status") == "cancelled", 30),
          "deleting the event cancels the local attendee's copy")
    cancels = server.sink.wait(
        lambda m: any(b"method=CANCEL" in raw and CARL in rcpts for _, rcpts, raw in m), 30)
    check(any(b"method=CANCEL" in raw and CARL in rcpts for _, rcpts, raw in cancels),
          "and the outside attendee gets a CANCEL")


# --- mail filters (docs/sieve.md) -------------------------------------------

SIEVE_USER = f"sieve@{DOMAIN}"
AWAY = f"away@{DOMAIN}"
AWAY2 = f"away2@{DOMAIN}"
LOOP1 = f"loop1@{DOMAIN}"
LOOP2 = f"loop2@{DOMAIN}"


SIEVE_USING = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:sieve",
    "urn:ietf:params:jmap:vacationresponse",
    "https://rustpost.org/ns/jmap/sieve",
]


def jmap_sieve(server, login, calls):
    """Logs `login` in to the webmail API and makes JMAP filter calls with
    its account id in every call: the webmail's path to scripts, out of
    office and runs (docs/sieve.md section 5)."""
    cookie, account = web_login(server, login)
    for call in calls:
        call[1]["accountId"] = account
    body = {"using": SIEVE_USING, "methodCalls": calls}
    response, data = https(server, "POST", "/jmap/api", body, cookie=cookie)
    if response.status != 200:
        raise AssertionError(f"JMAP answered {response.status}: {data[:200]}")
    return cookie, account, json.loads(data)["methodResponses"]


def jmap_upload(server, cookie, account, data, content_type="application/sieve"):
    connection = http.client.HTTPSConnection(HOST, server.http_port, context=tls_context(), timeout=10)
    connection.request("POST", f"/jmap/upload/{account}/", body=data, headers={
        "Cookie": cookie, "Content-Type": content_type, "X-RustPost-Request": "1",
    })
    response = connection.getresponse()
    body = response.read()
    connection.close()
    if response.status not in (200, 201):
        raise AssertionError(f"upload answered {response.status}: {body[:200]}")
    return json.loads(body)["blobId"]


def store_script(server, login, script):
    """Uploads `script` and makes it the account's active script over
    JMAP, as the webmail's raw editor does."""
    cookie, account = web_login(server, login)
    blob = jmap_upload(server, cookie, account, script.encode())
    _, _, responses = jmap_sieve(server, login, [["SieveScript/set", {
        "create": {"s": {"blobId": blob}}, "onSuccessActivateScript": "#s",
    }, "0"]])
    created = responses[0][1].get("created") or {}
    if not created.get("s", {}).get("isActive"):
        raise AssertionError(f"SieveScript/set did not store an active script: {responses}")


def enable_vacation(server, login, days=7):
    _, _, responses = jmap_sieve(server, login, [["VacationResponse/set", {
        "update": {"singleton": {
            "isEnabled": True, "subject": "Away", "textBody": "I am away until Monday.",
            "replyIntervalDays": days,
        }},
    }, "0"]])
    if responses[0][1].get("updated") != {"singleton": None}:
        raise AssertionError(f"VacationResponse/set failed: {responses}")


def start_run(server, login, folder, name, script):
    """Runs a one-rule script on `folder` through SieveRun/set."""
    _, _, responses = jmap_sieve(server, login, [["Mailbox/get", {}, "0"]])
    mailbox = next(m["id"] for m in responses[0][1]["list"] if m["name"] == folder)
    _, _, responses = jmap_sieve(server, login, [["SieveRun/set", {
        "create": {"r": {"mailboxId": mailbox, "name": name, "script": script}},
    }, "0"]])
    created = responses[0][1].get("created") or {}
    if "r" not in created:
        raise AssertionError(f"SieveRun/set did not start a run: {responses}")


def folder_messages(server, user, folder):
    """(flags, raw) of every message in `folder`, or [] if it is missing."""
    client = imap(server, user)
    try:
        status, _ = client.select(f'"{folder}"', readonly=True)
        if status != "OK":
            return []
        _, data = client.uid("FETCH", "1:*", "(FLAGS BODY.PEEK[])")
        return [(part[0], part[1]) for part in data if isinstance(part, tuple)]
    finally:
        client.logout()


def sieve_send(port, mail_from, rcpts, subject, headers=""):
    message = (
        f"{headers}From: Eva <{mail_from}>\r\nTo: {', '.join(rcpts)}\r\n"
        f"Subject: {subject}\r\nMessage-ID: <{subject}.{uuid.uuid4().hex}@partner.test>\r\n"
        f"\r\nBody of {subject}\r\n"
    )
    with smtplib.SMTP(HOST, port, local_hostname="client.test", timeout=10) as smtp:
        smtp.ehlo("client.test")
        smtp.starttls(context=tls_context())
        smtp.ehlo("client.test")
        smtp.sendmail(mail_from, rcpts, message.encode())
    return message


def replies_to(messages, rcpt):
    return [m for m in messages if m[0] == "" and rcpt in m[1]]


def test_sieve_delivery(server, binary, workdir):
    print("mail filters at delivery")
    for user in (SIEVE_USER, AWAY, AWAY2, LOOP1, LOOP2):
        server.admin("user", "add", user, env={"RUSTPOST_PASSWORD": PASSWORD})
    client = imap(server, SIEVE_USER)
    client.create("Finance")
    client.logout()
    store_script(server, SIEVE_USER, """require ["fileinto", "imap4flags", "ereject"];
if header :contains "subject" "invoice" {
    addflag "\\\\Flagged";
    fileinto "Finance";
    stop;
}
if header :contains "subject" "forward-me" {
    redirect "friend@partner.test";
    stop;
}
if header :contains "subject" "refuse-me" {
    ereject "This mailbox does not take refusals";
}
""")

    sieve_send(server.smtp_port, "eva@partner.test", [SIEVE_USER], "invoice-42")
    filed = eventually(lambda: folder_messages(server, SIEVE_USER, "Finance"))
    check(len(filed) == 1 and b"\\Flagged" in filed[0][0],
          "a script files into a folder with a flag (IMAP)")
    check(not folder_messages(server, SIEVE_USER, "INBOX"), "and the INBOX stays empty")

    original = sieve_send(server.smtp_port, "eva@partner.test", [SIEVE_USER], "forward-me")
    forwarded = server.sink.wait(
        lambda found: any("friend@partner.test" in m[1] for m in found))
    copy = [m for m in forwarded if "friend@partner.test" in m[1]]
    check(len(copy) == 1, "a redirect reaches the outside server")
    mail_from, _, raw = copy[0]
    check(mail_from == SIEVE_USER, "redirects are sent from the user's own address")
    header = b"\r\n" + raw.split(b"\r\n\r\n", 1)[0] + b"\r\n"
    check(f"\r\nDelivered-To: {SIEVE_USER}\r\n".encode() in header,
          "the copy carries Delivered-To")
    check(b"DKIM-Signature:" in raw and f"d={DOMAIN}".encode() in raw,
          "the copy is DKIM-signed")
    check(raw.endswith(original.split("\r\n\r\n", 1)[1].encode()), "the body is unchanged")
    check(original.split("\r\n\r\n", 1)[0].encode() in raw,
          "the original header fields are unchanged")

    try:
        sieve_send(server.smtp_port, "eva@partner.test", [SIEVE_USER], "refuse-me")
        refused = None
    except smtplib.SMTPDataError as error:
        refused = error
    check(refused is not None and refused.smtp_code == 550
          and b"does not take refusals" in refused.smtp_error,
          "ereject with one recipient is refused with 550 and the reason")

    print("out of office")
    enable_vacation(server, AWAY)
    before = len(server.sink.received())
    for subject in ("hello-1", "hello-2"):
        sieve_send(server.smtp_port, "eva@partner.test", [AWAY], subject)
    sieve_send(server.smtp_port, "list@partner.test", [AWAY], "newsletter",
               headers="List-Id: <news.partner.test>\r\n")
    sieve_send(server.smtp_port, "robot@partner.test", [AWAY], "automatic",
               headers="Auto-Submitted: auto-generated\r\n")
    server.sink.wait(lambda found: replies_to(found[before:], "eva@partner.test"))
    time.sleep(2)
    replies = replies_to(server.sink.received()[before:], "eva@partner.test")
    check(len(replies) == 1, "out of office replies once to two messages from one sender")
    reply = replies[0][2]
    check(b"Auto-Submitted: auto-replied" in reply and b"In-Reply-To: <hello-1." in reply,
          "the reply follows RFC 3834")
    others = [m for m in server.sink.received()[before:]
              if m[0] == "" and ({"list@partner.test", "robot@partner.test"} & set(m[1]))]
    check(not others, "no reply to a list message or to Auto-Submitted mail")
    check(len(folder_messages(server, AWAY, "INBOX")) == 4, "every message is still delivered")

    print("loops and script errors")
    store_script(server, LOOP1, f'redirect "{LOOP2}";\n')
    store_script(server, LOOP2, f'redirect "{LOOP1}";\n')
    sieve_send(server.smtp_port, "eva@partner.test", [LOOP1], "loop-1")

    def loop1_inbox():
        found = folder_messages(server, LOOP1, "INBOX")
        return found if len(found) >= 2 else None
    found = eventually(loop1_inbox, 20) or []
    subjects_seen = [email.message_from_bytes(raw)["Subject"] for _, raw in found]
    check("loop-1" in subjects_seen, "a loop between two local users stops and keeps the message")
    check(subjects_seen.count("Your mail filter failed") == 1,
          "the script error is reported with one notice")
    sieve_send(server.smtp_port, "eva@partner.test", [LOOP1], "loop-2")
    eventually(lambda: len(folder_messages(server, LOOP1, "INBOX")) >= 3, 20)
    time.sleep(1)
    subjects_seen = [email.message_from_bytes(raw)["Subject"]
                     for _, raw in folder_messages(server, LOOP1, "INBOX")]
    check("loop-2" in subjects_seen and subjects_seen.count("Your mail filter failed") == 1,
          "a second error keeps the message and sends no second notice that day")

    print("run a rule on a folder")
    for subject in ("old-news-1", "old-news-2", "keep-this"):
        sieve_send(server.smtp_port, "eva@partner.test", [SIEVE_USER], subject)
    eventually(lambda: len(folder_messages(server, SIEVE_USER, "INBOX")) >= 3)
    run_script = ('require ["fileinto", "imap4flags"];\r\n'
                  'if header :contains "subject" "old-news" '
                  '{ addflag "\\\\Seen"; fileinto "Archive"; }\r\n')
    start_run(server, SIEVE_USER, "INBOX", "Old news", run_script)
    moved = eventually(lambda: len(folder_messages(server, SIEVE_USER, "Archive")) == 2, 20)
    check(moved, "a run moves the matching messages")
    left = [email.message_from_bytes(raw)["Subject"]
            for _, raw in folder_messages(server, SIEVE_USER, "INBOX")]
    check(left == ["keep-this"], "and leaves the others")

    print("two nodes, one out-of-office user")
    enable_vacation(server, AWAY2)
    second = Server(binary, workdir_for_second_node(workdir), server.postgres)
    own = second.config.read_text()
    shared = own.replace(
        f"path = {toml_string(second.blobs)}", f"path = {toml_string(server.blobs)}")
    # Unchanged, the second node would keep blobs of its own and start all
    # the same, so the two nodes would not share what this test is about.
    check(shared != own, "the second node's configuration names its own blob store")
    second.config.write_text(shared)
    toml_values(second.config.read_text(), {("blobs", "path"): server.blobs})
    second.start()
    try:
        before = (len(server.sink.received()), len(second.sink.received()))
        threads = [
            threading.Thread(target=sieve_send,
                             args=(port, "eva@partner.test", [AWAY2], f"race-{i}"))
            for i, port in enumerate((server.smtp_port, second.smtp_port))
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        eventually(lambda: len(folder_messages(server, AWAY2, "INBOX")) == 2)
        time.sleep(3)
        replies = (replies_to(server.sink.received()[before[0]:], "eva@partner.test")
                   + replies_to(second.sink.received()[before[1]:], "eva@partner.test"))
        check(len(replies) == 1, "two nodes delivering at once send one reply")
    finally:
        second.stop()


def workdir_for_second_node(workdir):
    path = Path(workdir) / "node2"
    path.mkdir(exist_ok=True)
    return path


CONTACTS_USING = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:contacts",
    "https://rustpost.org/ns/jmap/contacts",
]


def jmap_contacts(server, cookie, calls):
    body = {"using": CONTACTS_USING, "methodCalls": calls}
    response, data = https(server, "POST", "/jmap/api", body, cookie=cookie)
    if response.status != 200:
        raise AssertionError(f"JMAP answered {response.status}: {data[:200]}")
    return json.loads(data)["methodResponses"]


def contacts_call(server, cookie, name, args):
    answer = jmap_contacts(server, cookie, [[name, args, "c"]])[0]
    if answer[0] == "error":
        raise AssertionError(f"{name} failed: {answer[1]}")
    return answer[1]


def dav(server, user, method, path, body=None, headers=None):
    """A CardDAV request with Basic authentication, as a client sends it."""
    connection = http.client.HTTPSConnection(
        HOST, server.http_port, context=tls_context(), timeout=10
    )
    token = base64.b64encode(f"{user}:{PASSWORD}".encode()).decode()
    all_headers = {"Authorization": f"Basic {token}", **(headers or {})}
    payload = body.encode() if isinstance(body, str) else body
    connection.request(method, path, body=payload, headers=all_headers)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response, data.decode(errors="replace")


def vcard_lines(text):
    """The unfolded content lines of a vCard."""
    return text.replace("\r\n ", "").replace("\r\n\t", "").split("\r\n")


def upload(server, cookie, account, data, content_type):
    connection = http.client.HTTPSConnection(
        HOST, server.http_port, context=tls_context(), timeout=10
    )
    connection.request("POST", f"/jmap/upload/{account}/", body=data, headers={
        "Cookie": cookie, "Content-Type": content_type, "X-RustPost-Request": "1",
    })
    response = connection.getresponse()
    answer = json.loads(response.read())
    connection.close()
    if response.status != 201:
        raise AssertionError(f"upload answered {response.status}: {answer}")
    return answer["blobId"]


def suggest(server, cookie, account, text):
    return contacts_call(server, cookie, "Recipient/suggest", {
        "accountId": account, "text": text, "limit": 20})["list"]


def test_contacts(server, schema):
    print("contacts: JMAP and CardDAV on the same cards, suggestions, the directory")
    ana_cookie, ana = web_login(server, USER)
    session = json.loads(https(server, "GET", "/jmap/session", cookie=ana_cookie)[1])
    caps = session["accounts"][ana]["accountCapabilities"]
    check("urn:ietf:params:jmap:contacts" in session["capabilities"]
          and "https://rustpost.org/ns/jmap/contacts" in caps,
          "the session announces contacts")
    directory = caps["https://rustpost.org/ns/jmap/contacts"]["directoryAccountId"]
    check(directory.startswith("dir-") and session["accounts"][directory]["isReadOnly"],
          "and the organization's read-only directory account")

    books = contacts_call(server, ana_cookie, "AddressBook/get", {"accountId": ana})["list"]
    book = next(b for b in books if b["isDefault"])["id"]
    home = f"/dav/addressbooks/{ana}/default/"

    # JMAP to CardDAV.
    created = contacts_call(server, ana_cookie, "ContactCard/set", {
        "accountId": ana, "create": {"c": {
            "addressBookIds": {book: True},
            "name": {"components": [{"kind": "given", "value": "Bo"},
                                    {"kind": "surname", "value": "Lind"}], "full": "Bo Lind"},
            "emails": {"x": {"address": "bo@example.net", "contexts": {"private": True}}},
        }}})["created"]["c"]
    resource = created["uid"].removeprefix("urn:uuid:") + ".vcf"
    response, text = dav(server, USER, "GET", home + resource)
    lines = vcard_lines(text)
    check(response.status == 200 and "VERSION:3.0" in lines and "FN:Bo Lind" in lines
          and any(l.startswith("EMAIL") and l.endswith(":bo@example.net") for l in lines),
          "a contact created through JMAP is read over CardDAV as vCard 3.0")

    # CardDAV to JMAP.
    uid = f"urn:uuid:{uuid.uuid4()}"
    card = ("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:" + uid + "\r\nFN:Cleo Thunder\r\n"
            "N:Thunder;Cleo;;;\r\nEMAIL;PREF=1:cleo@example.net\r\n"
            "X-THUNDERBIRD-ETAG:abc\r\nEND:VCARD\r\n")
    response, _ = dav(server, USER, "PUT", home + "cleo.vcf", card, {
        "Content-Type": "text/vcard; charset=utf-8", "If-None-Match": "*"})
    check(response.status == 201, "a vCard 4.0 card is PUT over CardDAV")
    found = jmap_contacts(server, ana_cookie, [
        ["ContactCard/query", {"accountId": ana, "filter": {"uid": uid}}, "q"],
        ["ContactCard/get", {"accountId": ana,
            "#ids": {"resultOf": "q", "name": "ContactCard/query", "path": "/ids"}}, "g"],
    ])[1][1]["list"]
    check(len(found) == 1 and found[0]["name"]["full"] == "Cleo Thunder"
          and [e["address"] for e in found[0]["emails"].values()] == ["cleo@example.net"],
          "and appears in JMAP")
    cleo = found[0]["id"]

    # An Apple group edited through JMAP keeps its X- form.
    group_uid = str(uuid.uuid4()).upper()
    group = ("BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Apple Inc.//macOS 15.0//EN\r\n"
             f"N:Friends\r\nFN:Friends\r\nX-ADDRESSBOOKSERVER-KIND:group\r\n"
             f"X-ADDRESSBOOKSERVER-MEMBER:{uid}\r\nUID:{group_uid}\r\n"
             "REV:2026-11-28T10:00:00Z\r\nEND:VCARD\r\n")
    response, _ = dav(server, USER, "PUT", home + f"{group_uid}.vcf", group, {
        "Content-Type": "text/vcard", "If-None-Match": "*"})
    check(response.status == 201, "an Apple-style group is PUT")
    groups = contacts_call(server, ana_cookie, "ContactCard/query", {
        "accountId": ana, "filter": {"uid": group_uid}})["ids"]
    updated = contacts_call(server, ana_cookie, "ContactCard/set", {
        "accountId": ana, "update": {groups[0]: {f"members/{created['uid']}": True}}})
    check(groups and groups[0] in (updated.get("updated") or {}),
          "a member is added to it through JMAP")
    _, text = dav(server, USER, "GET", home + f"{group_uid}.vcf")
    lines = vcard_lines(text)
    members = sorted(l.split(":", 1)[1] for l in lines
                     if l.startswith("X-ADDRESSBOOKSERVER-MEMBER"))
    check(members == sorted([uid, created["uid"]])
          and "X-ADDRESSBOOKSERVER-KIND:group" in lines
          and not any(l.startswith(("KIND", "MEMBER")) for l in lines)
          and "PRODID:-//Apple Inc.//macOS 15.0//EN" in lines,
          "and keeps the Apple form and its other lines")
    expanded = contacts_call(server, ana_cookie, "ContactGroup/expand", {
        "accountId": ana, "id": groups[0]})
    check(sorted(m["email"] for m in expanded["members"])
          == ["bo@example.net", "cleo@example.net"] and expanded["unresolved"] == 0,
          "the group expands to its members' addresses")

    # Import with a duplicate.
    vcf = ("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:imp-1\r\nFN:Imported One\r\n"
           "EMAIL:one@import.test\r\nEND:VCARD\r\n"
           "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:" + uid + "\r\nFN:Cleo Again\r\nEND:VCARD\r\n"
           "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:imp-3\r\nFN:Imported Three\r\nEND:VCARD\r\n")
    blob = upload(server, ana_cookie, ana, vcf.encode(), "text/vcard")
    report = contacts_call(server, ana_cookie, "ContactCard/import", {
        "accountId": ana, "addressBookId": book, "blobId": blob})
    check(sorted((report.get("created") or {}).keys()) == ["0", "2"]
          and [s["index"] for s in report.get("skipped") or []] == [1]
          and report["skipped"][0]["existingId"] == cleo,
          "an import of three cards stores two and skips the duplicate")

    # A send to a new address makes it a suggestion; forgetting removes it.
    stranger = f"zed{uuid.uuid4().hex[:6]}@remote.test"
    message = (f"From: Ana <{USER}>\r\nTo: Zed Stranger <{stranger}>\r\n"
               "Subject: hello\r\n\r\nhi\r\n")
    with smtplib.SMTP(HOST, server.submission_port, local_hostname="client.test",
                      timeout=10) as smtp:
        smtp.starttls(context=tls_context())
        smtp.login(USER, PASSWORD)
        smtp.sendmail(USER, [stranger], message.encode())
    recent = [s for s in suggest(server, ana_cookie, ana, stranger[:6]) if s["email"] == stranger]
    check(len(recent) == 1 and recent[0]["source"] == "recent"
          and recent[0]["name"] == "Zed Stranger",
          "a send over SMTP submission makes the address a recent suggestion")
    in_cards = contacts_call(server, ana_cookie, "ContactCard/query", {
        "accountId": ana, "filter": {"email": stranger}})["ids"]
    check(in_cards == [], "recent recipients are not contacts")
    forgotten = contacts_call(server, ana_cookie, "Recipient/forget", {
        "accountId": ana, "addresses": [stranger]})
    check(forgotten["forgotten"] == 1
          and not any(s["email"] == stranger
                      for s in suggest(server, ana_cookie, ana, stranger[:6])),
          "forgetting it removes the suggestion")

    # The directory: Bob is found until an administrator hides him.
    def bob_in_directory():
        ids = contacts_call(server, ana_cookie, "ContactCard/query", {
            "accountId": directory, "filter": {"email": BOB}})["ids"]
        return ids
    found = eventually(bob_in_directory, 30)
    check(len(found) == 1, "another user of the organization is in the directory")
    # Earlier tests sent to Bob, and a recent recipient outranks the
    # directory; forgetting them all leaves the directory's suggestion.
    cleared = contacts_call(server, ana_cookie, "Recipient/forget", {
        "accountId": ana, "addresses": None})
    check(cleared["forgotten"] >= 1, "forgetting every recent recipient")
    check(any(s["email"] == BOB and s["source"] == "directory"
              for s in suggest(server, ana_cookie, ana, "bob")),
          "and suggested from it")
    response, _ = https(server, "POST", "/api/auth/login",
                        {"username": ADMIN, "password": PASSWORD})
    admin = (response.getheader("Set-Cookie") or "").split(";")[0]
    bob_id = web_login(server, BOB)[1]
    response, data = https(server, "PATCH", f"/api/admin/users/{bob_id}",
                           {"directory": {"hidden": True, "title": "Engineer"}}, admin)
    user = json.loads(data)
    check(response.status == 200 and user["directory"]["hidden"] is True
          and user["directory"]["title"] == "Engineer",
          "an administrator hides a user from the directory")
    check(not any(s["email"] == BOB for s in suggest(server, ana_cookie, ana, "bob"))
          and bob_in_directory() == [],
          "a hidden user is in neither the suggestions nor the directory")
    response, data = https(server, "GET", "/api/admin/users?directory=hidden", cookie=admin)
    check([u["address"] for u in json.loads(data)["items"]] == [BOB],
          "the users list filters hidden users")
    https(server, "PATCH", f"/api/admin/users/{bob_id}", {"directory": {"hidden": False}}, admin)

    # Keys: one from a personal card, one Bob published in the directory.
    key = base64.b64encode(b"personal key bytes").decode()
    keyed = ("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:keyed-bob\r\nFN:Bob Keyed\r\n"
             f"EMAIL:{BOB}\r\nKEY;ENCODING=b;TYPE=PGP-KEYS:{key}\r\nEND:VCARD\r\n")
    response, _ = dav(server, USER, "PUT", home + "keyed-bob.vcf", keyed, {
        "Content-Type": "text/vcard", "If-None-Match": "*"})
    check(response.status == 201, "a card with a KEY is PUT")
    published = b"directory key bytes"
    # No API publishes directory keys yet (the crypto design will call
    # Contacts::publish_directory_keys), so the row is written directly.
    db = Postgres(schema.url)
    try:
        db.execute(
            f"INSERT INTO {schema.name}.directory_key "
            "(org_id, entry_id, n, media_type, data, created_at) "
            f"SELECT org_id, id, 0, 'application/pgp-keys', '\\x{published.hex()}'::bytea, 0 "
            f"FROM {schema.name}.directory_entry WHERE account_id = '{bob_id}'"
        )
    finally:
        db.close()
    keys = contacts_call(server, ana_cookie, "ContactKey/get", {
        "accountId": ana, "addresses": [BOB, "nobody@remote.test"]})["list"]
    sources = sorted((k["source"], base64.b64decode(k["data"])) for k in keys[BOB])
    check(sources == [("directory", published), ("personal", b"personal key bytes")]
          and keys["nobody@remote.test"] == [],
          "ContactKey/get returns the card's KEY and the published directory key")


def test_restart_keeps_data(server):
    print("clean restart")
    before = set(subjects(server))
    server.stop()
    server.start()
    check(set(subjects(server)) == before, "mailbox unchanged after restart")


def test_kill9(server, rounds, senders):
    print(f"kill -9 durability: {rounds} rounds, {senders} concurrent senders")
    acknowledged = []
    lock = threading.Lock()
    counter = iter(range(10**9))
    total_failed = 0

    for round_number in range(rounds):
        stop = threading.Event()

        def sender(worker):
            nonlocal total_failed
            while not stop.is_set():
                with lock:
                    subject = f"k9-{round_number}-{worker}-{next(counter)}"
                try:
                    send(server, subject, timeout=3)
                except (OSError, smtplib.SMTPException):
                    # Not acknowledged, so it may legitimately be missing.
                    with lock:
                        total_failed += 1
                    continue
                with lock:
                    acknowledged.append(subject)

        threads = [threading.Thread(target=sender, args=(i,)) for i in range(senders)]
        for thread in threads:
            thread.start()
        time.sleep(0.6)
        server.kill9()
        stop.set()
        for thread in threads:
            thread.join()
        server.start()

    found = subjects(server)
    missing = sorted(set(acknowledged) - set(found))
    print(f"  acknowledged {len(acknowledged)}, interrupted {total_failed}, stored {len(found)}")
    check(len(acknowledged) > 0, "some mail was acknowledged during the crashes")
    check(not missing, f"no acknowledged message lost (missing: {missing[:5]})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument(
        "--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"),
        help="database URL (default: RUSTPOST_E2E_POSTGRES_URL)",
    )
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--senders", type=int, default=4)
    args = parser.parse_args()
    if not args.postgres:
        parser.error(
            "needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL "
            "to a database the test may use (it creates and drops a schema there)"
        )

    test_toml_string()
    schema = Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = Server(os.path.abspath(args.binary), workdir, schema.server_url)
            try:
                server.admin("domain", "add", DOMAIN)
                server.admin("user", "add", USER, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("user", "add", BOB, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("user", "add", ADMIN, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("admin", "grant", ADMIN)
                server.start()
                test_round_trip(server)
                test_search(server)
                test_condstore_qresync(server)
                test_inbound_protection(server)
                test_starttls(server)
                test_starttls_reply_in_one_piece(server)
                test_bad_password(server)
                test_webmail_api(server)
                test_submission(server)


                test_organize(server)
                test_admin_api(server)
                test_antispam_admin(server)
                test_tracking(server)
                test_calendar_scheduling(server)
                test_contacts(server, schema)
                test_sieve_delivery(server, os.path.abspath(args.binary), workdir)
                test_restart_keeps_data(server)
                test_kill9(server, args.rounds, args.senders)
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-2000:], file=sys.stderr)
                raise
            finally:
                server.stop()
    finally:
        schema.drop()
    print("e2e passed")


if __name__ == "__main__":
    main()
