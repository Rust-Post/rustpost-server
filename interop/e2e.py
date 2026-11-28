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

The server runs on PostgreSQL. Give the URL of a database the test may use
with --postgres or RUSTPOST_E2E_POSTGRES_URL; each run creates a schema of
its own there and drops it at the end, so runs never see each other's data.

Usage: interop/e2e.py path/to/rustpost [--postgres URL]
Standard library only, plus the `openssl` command for a throwaway certificate.
"""

import argparse
import base64
import email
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
    }
    # ok.e2e.test is a well-formed blocklist: it lists the test entry
    # 127.0.0.2 and nothing else. bl.e2e.test also lists the test client,
    # which is 127.0.0.1, the one address no real list may have, so its own
    # test rightly complains. public.e2e.test answers like Spamhaus does
    # through a public resolver: 127.255.255.254, which means "I will not
    # tell you", never "listed".
    A = {
        "client.test": "127.0.0.1",
        "2.0.0.127.ok.e2e.test": "127.0.0.2",
        "1.0.0.127.bl.e2e.test": "127.0.0.2",
        "2.0.0.127.bl.e2e.test": "127.0.0.2",
        "1.0.0.127.public.e2e.test": "127.255.255.254",
        "2.0.0.127.public.e2e.test": "127.255.255.254",
    }
    PTR = {"1.0.0.127.in-addr.arpa": "client.test"}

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
            target = self.PTR[name].split(".")
            data.append(b"".join(bytes([len(l)]) + l.encode() for l in target) + b"\0")
        exists = any(name in table for table in (self.TXT, self.A, self.PTR))
        # A response, authoritative, recursion available; NXDOMAIN if unknown.
        flags = 0x8580 | (0 if exists else 3)
        header = query[:2] + struct.pack("!HHHHH", flags, 1, len(data), 0, 0)
        records = b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(rdata)) + rdata
            for rdata in data
        )
        return header + question + records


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
                inner = hashlib.md5(self.password.encode() + self.user.encode()).hexdigest()
                outer = hashlib.md5(inner.encode() + body[4:8]).hexdigest()
                self._send(b"p", b"md5" + outer.encode() + b"\0")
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
        self.dns = NameServer()
        self.dns.start()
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
        self.config.write_text(f"""
hostname = "mail.{DOMAIN}"
[store]
url = "{postgres}"
[blobs]
path = "{self.workdir}/blobs"
[tls]
cert = "{cert}"
key = "{key}"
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
""")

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
    check(parsed["X-Spam-Status"].startswith("No, score=2.0 required=5.0"),
          "X-Spam-Status explains the score")
    check("tests=NO_DKIM,MISSING_DATE" in parsed["X-Spam-Status"], "and names the tests")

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
    check(kinds(full) == ["received", "filtered", "delivered"], "its timeline is complete")
    check(full["client"] == {"ip": "127.0.0.1", "helo": "client.test", "tls": True},
          "the client session is recorded, TLS included")
    check(full["events"][2]["mailbox"] == "inbox" and full["events"][2]["recipient"] == USER,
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
    check(kinds(full) == ["submitted", "queued", "attempt"], "its timeline is complete")
    attempt = full["events"][2]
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
                test_inbound_protection(server)
                test_starttls(server)
                test_bad_password(server)
                test_webmail_api(server)
                test_submission(server)


                test_organize(server)
                test_admin_api(server)
                test_antispam_admin(server)
                test_tracking(server)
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
