#!/usr/bin/env python3
"""Scripted ManageSieve client test of the running binary (docs/sieve.md 9.3).

Plays the sequences the clients of the design's matrix use (Thunderbird's
Sieve add-on, Roundcube, sieve-connect) against a real server on its
ManageSieve port: the greeting and capabilities; AUTHENTICATE refused
before STARTTLS; STARTTLS and the new capabilities; PLAIN with and without
an initial response; a wrong password three times (BYE); HAVESPACE with
both quota codes; PUTSCRIPT of a valid, a warning and an invalid script,
with the line and column of the NO text checked; CHECKSCRIPT; LISTSCRIPTS,
SETACTIVE, SETACTIVE "", GETSCRIPT byte for byte, RENAMESCRIPT of the
active script, DELETESCRIPT of the active one refused; pipelined commands;
a script uploaded here shows in SieveScript/get over JMAP with the same
content and one saved over JMAP shows here; a message delivered over port
25 is filed by the active script; and the administrator's switch turning
the service off.

Usage: interop/managesieve.py path/to/rustpost [--postgres URL]
Standard library only (socket, ssl, base64), plus the `openssl` command,
like interop/e2e.py, whose server harness it reuses.
"""

import argparse
import base64
import http.client
import importlib.util
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

DOMAIN = e2e.DOMAIN
ANA = f"ana@{DOMAIN}"
BO = f"bo@{DOMAIN}"
ADMIN = f"root@{DOMAIN}"
PASSWORD = e2e.PASSWORD
HOST = e2e.HOST
check = e2e.check

SIEVE = "urn:ietf:params:jmap:sieve"
RUSTPOST_SIEVE = "https://rustpost.org/ns/jmap/sieve"
CORE = "urn:ietf:params:jmap:core"
MAIL = "urn:ietf:params:jmap:mail"


class Sieve:
    """A ManageSieve client that reads whole responses, literals included."""

    def __init__(self, port):
        self.sock = socket.create_connection((HOST, port), timeout=20)
        self.buf = b""

    def send(self, data):
        self.sock.sendall(data.encode() if isinstance(data, str) else data)

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError(f"connection closed; had {self.buf!r}")
        self.buf += chunk

    def _line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _exact(self, n):
        while len(self.buf) < n:
            self._fill()
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def item(self):
        """One response line with any literals it carries, as (text, literals)."""
        line = self._line()
        literals = []
        while (m := re.search(rb"\{(\d+)\}$", line)):
            literal = self._exact(int(m.group(1)))
            literals.append(literal)
            line = line[: m.start()] + b"<literal>" + self._line()
        return line.decode(), literals

    def response(self):
        """Lines up to OK, NO or BYE: (lines, final line, literals of all)."""
        lines, literals = [], []
        while True:
            text, lits = self.item()
            literals += lits
            if re.match(r"^(OK|NO|BYE)( |$)", text):
                return lines, text, literals
            lines.append(text)

    def run(self, command):
        self.send(command + "\r\n")
        return self.response()

    def starttls(self):
        _, final, _ = self.run("STARTTLS")
        check(final == "OK", "STARTTLS is OK")
        context = e2e.tls_context()
        self.sock = context.wrap_socket(self.sock, server_hostname="localhost")
        self.buf = b""
        return self.response()

    def authenticate(self, user, password):
        token = base64.b64encode(f"\0{user}\0{password}".encode()).decode()
        return self.run(f'AUTHENTICATE "PLAIN" "{token}"')[1]

    def closed(self):
        try:
            while True:
                if not self.sock.recv(4096):
                    return True
        except (OSError, ssl.SSLError):
            return True

    def close(self):
        self.sock.close()


def literal(text):
    data = text.encode()
    return f"{{{len(data)}+}}\r\n".encode() + data


def capabilities(lines):
    """{name: value} from the capability lines."""
    found = {}
    for line in lines:
        m = re.match(r'^"([^"]+)"(?: "((?:[^"\\]|\\.)*)")?$', line)
        if m:
            found[m.group(1)] = m.group(2)
    return found


def logged_in(server, user=ANA):
    client = Sieve(server.sieve_port)
    client.response()
    client.starttls()
    final = client.authenticate(user, PASSWORD)
    check(final == "OK", f"{user} logs in")
    return client


def test_greeting_tls_and_auth(server):
    print("greeting, STARTTLS and SASL PLAIN")
    client = Sieve(server.sieve_port)
    lines, final, _ = client.response()
    caps = capabilities(lines)
    check(final == 'OK "RustPost ManageSieve ready"', "greeting ends with OK")
    check(caps.get("IMPLEMENTATION") == "RustPost", "IMPLEMENTATION without a version")
    check(caps.get("SASL") == "", "no SASL mechanism before TLS")
    check("STARTTLS" in caps, "STARTTLS offered before TLS")
    check(caps.get("VERSION") == "1.0", "VERSION 1.0")
    check("fileinto" in caps.get("SIEVE", "").split(), "SIEVE lists fileinto")
    check(caps.get("MAXREDIRECTS") == "4", "MAXREDIRECTS is the default 4")
    check("OWNER" not in caps, "no OWNER before login")
    final = client.authenticate(ANA, PASSWORD)
    check(final == 'NO (ENCRYPT-NEEDED) "Use STARTTLS first"', "PLAIN refused before STARTTLS")
    lines, final, _ = client.starttls()
    caps = capabilities(lines)
    check(final == "OK", "capabilities again after the handshake")
    check(caps.get("SASL") == "PLAIN" and "STARTTLS" not in caps, "PLAIN, and no STARTTLS, after TLS")
    final = client.authenticate(ANA, PASSWORD)
    check(final == "OK", "PLAIN with an initial response")
    lines, final, _ = client.run("CAPABILITY")
    caps = capabilities(lines)
    check(caps.get("OWNER") == ANA, "OWNER after login")
    client.run("LOGOUT")
    client.close()

    client = Sieve(server.sieve_port)
    client.response()
    client.starttls()
    client.send('AUTHENTICATE "PLAIN"\r\n')
    text, _ = client.item()
    check(text == '""', "an empty challenge without an initial response")
    token = base64.b64encode(f"\0{ANA}\0{PASSWORD}".encode()).decode()
    _, final, _ = client.run(f'"{token}"')
    check(final == "OK", "PLAIN without an initial response")
    client.close()

    client = Sieve(server.sieve_port)
    client.response()
    client.starttls()
    finals = [client.authenticate(ANA, "wrong") for _ in range(3)]
    check(finals[:2] == ['NO "Authentication failed"'] * 2, "two wrong passwords: NO")
    check(finals[2].startswith("BYE"), "the third: BYE")
    check(client.closed(), "and the connection closes")


def test_quota(server):
    print("HAVESPACE and the quota codes")
    client = logged_in(server, BO)
    _, final, _ = client.run('HAVESPACE "small" 100')
    check(final == "OK", "HAVESPACE within the limits")
    _, final, _ = client.run('HAVESPACE "big" 70000')
    check(final.startswith("NO (QUOTA/MAXSIZE)") and "65536" in final, "QUOTA/MAXSIZE over 64 KiB")
    for n in range(20):
        client.send(f'PUTSCRIPT "s{n}" '.encode() + literal("keep;\r\n") + b"\r\n")
        _, final, _ = client.response()
        if final != "OK":
            raise AssertionError(f"PUTSCRIPT s{n}: {final}")
    _, final, _ = client.run('HAVESPACE "s20" 10')
    check(final.startswith("NO (QUOTA/MAXSCRIPTS)") and "20" in final, "QUOTA/MAXSCRIPTS at 20 scripts")
    _, final, _ = client.run('HAVESPACE "s3" 10')
    check(final == "OK", "replacing an existing script needs no new slot")
    client.send(b'PUTSCRIPT "s20" ' + literal("keep;\r\n") + b"\r\n")
    _, final, _ = client.response()
    check(final.startswith("NO (QUOTA/MAXSCRIPTS)"), "PUTSCRIPT of a 21st script refused")
    client.close()


VALID = 'require ["fileinto"];\r\nif header :contains "subject" "[work]" {\r\n    fileinto "Work";\r\n}\r\n'
WARNING = 'require ["fileinto"]; fileinto "Archiv/2026"; redirect "a@b.example";\r\n'
INVALID = 'require "fileinto";\r\nif header :contains "subject" "x" { filein "Work"; }\r\n'


def test_scripts(server):
    print("PUTSCRIPT, CHECKSCRIPT and the script commands")
    client = logged_in(server)
    client.send(b'PUTSCRIPT "work" ' + literal(VALID) + b"\r\n")
    _, final, _ = client.response()
    check(final == "OK", "a valid script is stored")

    client.send(b'PUTSCRIPT "warn" ' + literal(WARNING) + b"\r\n")
    _, final, lits = client.response()
    text = final + "".join(l.decode() for l in lits)
    check(final.startswith("OK (WARNINGS)"), "a script with a warning is stored with WARNINGS")
    check(re.search(r"line 1, column \d+: .*Archiv/2026", text) is not None,
          f"the warning names the line and the mailbox ({text})")

    client.send(b'PUTSCRIPT "bad" ' + literal(INVALID) + b"\r\n")
    _, final, lits = client.response()
    text = final + "".join(l.decode() for l in lits)
    column = INVALID.split("\r\n")[1].index("filein") + 1
    check(final.startswith("NO"), "an invalid script is refused")
    check(f"line 2, column {column}:" in text and "filein" in text,
          f"the NO text has line 2, column {column} ({text})")

    _, final, _ = client.run('CHECKSCRIPT "keep;"')
    check(final == "OK", "CHECKSCRIPT of a valid script")
    client.send(b"CHECKSCRIPT " + literal(INVALID) + b"\r\n")
    _, final, lits = client.response()
    text = final + "".join(l.decode() for l in lits)
    check(final.startswith("NO") and f"line 2, column {column}:" in text, "CHECKSCRIPT reports the error")

    lines, final, _ = client.run("LISTSCRIPTS")
    check(final == "OK" and '"work"' in lines and '"warn"' in lines, "LISTSCRIPTS")
    check(not any("bad" in line for line in lines), "nothing stored for the invalid script")
    _, final, _ = client.run('SETACTIVE "work"')
    check(final == "OK", "SETACTIVE")
    lines, _, _ = client.run("LISTSCRIPTS")
    check('"work" ACTIVE' in lines, "the active script is marked ACTIVE")
    _, final, _ = client.run('SETACTIVE "nope"')
    check(final.startswith("NO (NONEXISTENT)"), "SETACTIVE of a missing script: NONEXISTENT")
    _, final, lits = client.run('GETSCRIPT "work"')
    check(final == "OK" and lits == [VALID.encode()], "GETSCRIPT gives the script byte for byte")
    _, final, _ = client.run('GETSCRIPT "nope"')
    check(final.startswith("NO (NONEXISTENT)"), "GETSCRIPT of a missing script: NONEXISTENT")

    _, final, _ = client.run('RENAMESCRIPT "work" "warn"')
    check(final.startswith("NO (ALREADYEXISTS)"), "RENAMESCRIPT onto a taken name: ALREADYEXISTS")
    _, final, _ = client.run('RENAMESCRIPT "work" "Work rules"')
    check(final == "OK", "RENAMESCRIPT of the active script")
    lines, _, _ = client.run("LISTSCRIPTS")
    check('"Work rules" ACTIVE' in lines, "it stays active under its new name")
    _, final, _ = client.run('DELETESCRIPT "Work rules"')
    check(final.startswith("NO (ACTIVE)"), "DELETESCRIPT of the active script: ACTIVE")
    _, final, _ = client.run('DELETESCRIPT "warn"')
    check(final == "OK", "DELETESCRIPT of another")

    _, final, _ = client.run('SETACTIVE ""')
    check(final == "OK", 'SETACTIVE "" deactivates')
    lines, _, _ = client.run("LISTSCRIPTS")
    check(not any(line.endswith("ACTIVE") for line in lines), "nothing is active")
    _, final, _ = client.run('SETACTIVE "Work rules"')
    check(final == "OK", "and activates again")

    # Pipelined: several commands in one write, answered in order.
    client.send(b'PUTSCRIPT "piped" ' + literal("keep;\r\n")
                + b'\r\nLISTSCRIPTS\r\nGETSCRIPT "piped"\r\nNOOP "sync-1"\r\n')
    _, first, _ = client.response()
    lines, second, _ = client.response()
    _, third, lits = client.response()
    _, fourth, _ = client.response()
    check(first == "OK" and second == "OK" and '"piped"' in lines, "pipelined PUTSCRIPT and LISTSCRIPTS")
    check(third == "OK" and lits == [b"keep;\r\n"], "pipelined GETSCRIPT")
    check(fourth == 'OK (TAG "sync-1") "Done"', "NOOP echoes its tag")
    client.send(b'DELETESCRIPT "piped"\r\nLOGOUT\r\n')
    client.response()
    _, final, _ = client.response()
    check(final == "OK" and client.closed(), "LOGOUT closes")


def web_login(server, user):
    response, _ = e2e.https(server, "POST", "/api/auth/login", {"username": user, "password": PASSWORD})
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    account = json.loads(e2e.https(server, "GET", "/api/auth/me", cookie=cookie)[1])["accountId"]
    return cookie, account


def jmap(server, cookie, using, calls):
    response, data = e2e.https(server, "POST", "/jmap/api", {"using": using, "methodCalls": calls}, cookie=cookie)
    if response.status != 200:
        raise AssertionError(f"JMAP answered {response.status}: {data[:200]}")
    return json.loads(data)["methodResponses"]


def upload(server, cookie, account, data, content_type="application/sieve"):
    connection = http.client.HTTPSConnection(HOST, server.http_port, context=e2e.tls_context(), timeout=20)
    connection.request("POST", f"/jmap/upload/{account}/", body=data, headers={
        "Cookie": cookie, "Content-Type": content_type, "X-RustPost-Request": "1",
    })
    response = connection.getresponse()
    body = response.read()
    connection.close()
    if response.status not in (200, 201):
        raise AssertionError(f"upload answered {response.status}: {body[:200]}")
    return json.loads(body)["blobId"]


def download(server, cookie, account, blob_id):
    response, data = e2e.https(server, "GET", f"/jmap/download/{account}/{blob_id}/script.sieve?type=application/sieve",
                               cookie=cookie)
    return response.status, data


def test_jmap_sees_the_same_scripts(server):
    print("ManageSieve and JMAP share one model of scripts")
    cookie, account = web_login(server, ANA)
    using = [CORE, SIEVE, RUSTPOST_SIEVE]
    got = jmap(server, cookie, using, [["SieveScript/get", {"accountId": account, "ids": None}, "0"]])[0][1]
    scripts = {s["name"]: s for s in got["list"]}
    check("Work rules" in scripts and scripts["Work rules"]["isActive"], "the ManageSieve script is in SieveScript/get, active")
    status, data = download(server, cookie, account, scripts["Work rules"]["blobId"])
    check(status == 200 and data == VALID.encode(), "its blob downloads with the same bytes")
    check(scripts["Work rules"]["blobId"].startswith("H"), "script blobs are H ids")
    state = got["state"]

    content = 'require ["fileinto"];\r\nif header :is "subject" "from jmap" { fileinto "Jmap"; }\r\n'
    blob = upload(server, cookie, account, content.encode())
    created = jmap(server, cookie, using, [["SieveScript/set", {
        "accountId": account, "ifInState": state,
        "create": {"j": {"name": "from-jmap", "blobId": blob}},
    }, "0"]])[0][1]
    check("j" in created.get("created", {}), f"SieveScript/set creates a script ({created})")
    stale = jmap(server, cookie, using, [["SieveScript/set", {
        "accountId": account, "ifInState": state, "destroy": [created["created"]["j"]["id"]],
    }, "0"]])[0]
    check(stale[0] == "error" and stale[1]["type"] == "stateMismatch", "a stale ifInState is stateMismatch")

    client = logged_in(server)
    _, final, lits = client.run('GETSCRIPT "from-jmap"')
    check(final == "OK" and lits == [content.encode()], "the JMAP script reads back over ManageSieve byte for byte")
    _, final, _ = client.run('DELETESCRIPT "from-jmap"')
    check(final == "OK", "and is deleted over ManageSieve")
    client.close()
    got = jmap(server, cookie, using, [["SieveScript/get", {"accountId": account, "ids": None}, "0"]])[0][1]
    check("from-jmap" not in {s["name"] for s in got["list"]}, "JMAP sees the delete")
    check(got["state"] != state, "and the state moved")


def test_delivery_is_filtered(server):
    print("a message over port 25 is filed by the active script")
    e2e.send(server, "[work] quarterly report")
    e2e.send(server, "lunch")
    client = e2e.imap(server)
    deadline = time.time() + 15
    filed = []
    while time.time() < deadline:
        status, _ = client.select('"Work"', readonly=True)
        if status == "OK":
            _, data = client.search(None, "ALL")
            if data[0].split():
                _, parts = client.fetch(data[0].split()[0].decode(), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
                filed = [p[1].decode() for p in parts if isinstance(p, tuple)]
                break
        time.sleep(0.2)
    check(any("[work] quarterly report" in f for f in filed), "the matching message is in Work")
    client.select("INBOX", readonly=True)
    client.logout()
    check("lunch" in e2e.subjects(server), "the other one is in the Inbox")


def test_admin_switch(server):
    print("the administrator's switch")
    response, _ = e2e.https(server, "POST", "/api/auth/login", {"username": ADMIN, "password": PASSWORD})
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
    response, data = e2e.https(server, "PATCH", "/api/admin/sieve/settings", {"manageSieve": False}, cookie)
    settings = json.loads(data)
    check(response.status == 200 and settings["manageSieve"] is False, "ManageSieve switched off")
    check(settings.get("listener") == f"{HOST}:{server.sieve_port}", "the settings show this node's listener")
    client = Sieve(server.sieve_port)
    _, final, _ = client.response()
    check(final == 'BYE "ManageSieve is turned off on this server"', "a new connection gets BYE")
    client.close()
    response, _ = e2e.https(server, "PATCH", "/api/admin/sieve/settings", {"manageSieve": True}, cookie)
    check(response.status == 200, "and on again")
    client = Sieve(server.sieve_port)
    _, final, _ = client.response()
    check(final.startswith("OK"), "connections are accepted again")
    client.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    binary = os.path.abspath(args.binary)
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = e2e.Server(binary, workdir, schema.server_url)
            server.sieve_port = e2e.free_port()
            server.config.write_text(
                server.config.read_text() + f'[managesieve]\nlisten = "{HOST}:{server.sieve_port}"\n'
            )
            try:
                server.admin("domain", "add", DOMAIN)
                for user in (ANA, BO, ADMIN):
                    server.admin("user", "add", user, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("admin", "grant", ADMIN)
                server.start()
                deadline = time.time() + 10
                while True:
                    try:
                        socket.create_connection((HOST, server.sieve_port), 0.2).close()
                        break
                    except OSError:
                        if time.time() > deadline:
                            raise
                        time.sleep(0.05)
                # e2e.py's IMAP and SMTP helpers act for ana@. The script
                # files into Work, which must exist (folders are never
                # created implicitly).
                assert e2e.USER == ANA
                imap = e2e.imap(server)
                imap.create("Work")
                imap.logout()
                test_greeting_tls_and_auth(server)
                test_quota(server)
                test_scripts(server)
                test_jmap_sees_the_same_scripts(server)
                test_delivery_is_filtered(server)
                test_admin_switch(server)
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                server.stop()
    finally:
        schema.drop()
    print("managesieve passed")


if __name__ == "__main__":
    main()
