#!/usr/bin/env python3
"""Interop test of OpenPGP and S/MIME support (docs/crypto.md 9.1) against
the running binary.

- WKD: the advanced path (domain in the path) and the direct path (domain
  from Host), `policy`, HEAD, the CORS header, 404 for an unpublished key
  and for a domain with WKD off; the hash is computed here, and the served
  key is read with a small OpenPGP packet reader: it carries only the
  user ID of the address asked for.
- Keys reach the server through `CryptoKey/set`.
- `KeyLookup/get` for a local user and for a remote one whose WKD this
  script serves over TLS (the server's lookups are pointed at it through
  the fake name server, `fetch_roots` and `fetch_port`).
- Autocrypt: a header from a sender whose SPF aligns (DMARC passes or the
  domain has no policy) is collected; one whose SPF fails is not.
- Pass-through (docs/crypto.md 4.1): PGP/MIME signed and encrypted, inline
  PGP, S/MIME multipart/signed, opaque signed-data and enveloped fixtures
  go in through port 25, port 587, and `Email/import` + `EmailSubmission/set`,
  out to local mailboxes and to the SMTP sink; the bytes after the
  top-level header block must be the originals. The `security` property
  and the empty previews of encrypted mail are checked on the way.

Usage: python3 -I interop/crypto.py target/debug/rustpost --postgres URL
Standard library only, plus the `openssl` command, like interop/e2e.py.
"""

import argparse
import base64
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import smtplib
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

FIXTURES = HERE / "fixtures" / "crypto"
DOMAIN = e2e.DOMAIN
ANA, BOB, ROOT = e2e.USER, e2e.BOB, e2e.ADMIN
CARL = "carl@partner.test"
PASSWORD = e2e.PASSWORD
check = e2e.check
CRYPTO = "https://rustpost.org/ns/jmap/crypto"
CONTACTS = ["urn:ietf:params:jmap:contacts", "https://rustpost.org/ns/jmap/contacts"]
USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
         "urn:ietf:params:jmap:submission", CRYPTO, *CONTACTS]
MESSAGES = {
    "pgp-signed": "pgp-signed",
    "pgp-encrypted": "pgp-encrypted",
    "pgp-inline": "pgp-inline-signed",
    "smime-signed": "smime-signed",
    "smime-opaque": "smime-signed-opaque",
    "smime-enveloped": "smime-encrypted",
}


# --- OpenPGP, just enough to look at keys -----------------------------------

def dearmor(data):
    text = data.decode("ascii")
    lines = text.strip().splitlines()
    body = []
    started = False
    for line in lines[1:]:
        if not started:
            started = line.strip() == ""
            continue
        if line.startswith("=") or line.startswith("-----END"):
            break
        body.append(line.strip())
    return base64.b64decode("".join(body))


def packets(data):
    """(tag, body) of each packet, old and new formats (RFC 9580 4.2)."""
    out, at = [], 0
    while at < len(data):
        head = data[at]
        if head & 0x80 == 0:
            raise ValueError("not an OpenPGP packet")
        if head & 0x40:
            tag, at = head & 0x3F, at + 1
            first = data[at]
            if first < 192:
                length, at = first, at + 1
            elif first < 224:
                length, at = ((first - 192) << 8) + data[at + 1] + 192, at + 2
            elif first == 255:
                length, at = int.from_bytes(data[at + 1:at + 5], "big"), at + 5
            else:
                raise ValueError("partial lengths do not occur in keys")
        else:
            tag, kind, at = (head >> 2) & 0x0F, head & 3, at + 1
            size = {0: 1, 1: 2, 2: 4}[kind]
            length, at = int.from_bytes(data[at:at + size], "big"), at + size
        out.append((tag, data[at:at + length]))
        at += length
    return out


def user_ids(data):
    return [body.decode() for tag, body in packets(data) if tag == 13]


ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"


def wkd_hash(local):
    digest = hashlib.sha1(local.encode().lower()).digest()
    bits = "".join(f"{b:08b}" for b in digest)
    return "".join(ZBASE32[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


# --- the outside world's WKD ----------------------------------------------

class FakeWkd(threading.Thread):
    """openpgpkey.remote.test over TLS, with a certificate of a CA made
    here; it serves Bo's key for bo@remote.test."""

    def __init__(self, workdir):
        super().__init__(daemon=True)
        workdir = Path(workdir)
        self.ca = workdir / "wkd-ca.pem"
        ca_key, key, csr, cert = (workdir / n for n in ("wkd-ca.key", "wkd.key", "wkd.csr", "wkd.pem"))
        ext = workdir / "wkd.ext"
        ext.write_text("subjectAltName=DNS:openpgpkey.remote.test,DNS:remote.test\n")
        run = lambda *a: subprocess.run(a, check=True, capture_output=True)
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", ca_key, "-out", self.ca, "-days", "1", "-subj", "/CN=WKD test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=openpgpkey.remote.test")
        run("openssl", "x509", "-req", "-in", csr, "-CA", self.ca, "-CAkey", ca_key,
            "-set_serial", "7", "-days", "1", "-extfile", ext, "-out", cert)
        self.key = dearmor((FIXTURES / "gpg-rsa3072.asc").read_bytes())
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append((self.headers.get("Host"), self.path))
                path = self.path.split("?")[0]
                if path == f"/.well-known/openpgpkey/remote.test/hu/{wkd_hash('bo')}":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(outer.key)))
                    self.end_headers()
                    self.wfile.write(outer.key)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer((e2e.HOST, 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]

    def run(self):
        self.httpd.serve_forever()


# --- talking to the server --------------------------------------------------

def request(server, method, path, body=None, headers=None, cookie=None):
    connection = http.client.HTTPSConnection(
        e2e.HOST, server.http_port, context=e2e.tls_context(), timeout=20)
    headers = dict(headers or {})
    if method not in ("GET", "HEAD"):
        headers.setdefault("X-RustPost-Request", "1")
    if cookie:
        headers["Cookie"] = cookie
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = response.read()
    result = (response.status, {k.lower(): v for k, v in response.getheaders()}, data)
    connection.close()
    return result


def jmap(server, cookie, calls):
    body = json.dumps({"using": USING, "methodCalls": calls})
    status, _, data = request(server, "POST", "/jmap/api", body,
                              {"Content-Type": "application/json"}, cookie)
    if status != 200:
        raise AssertionError(f"JMAP answered {status}: {data[:300]}")
    return json.loads(data)["methodResponses"]


def mailbox(server, cookie, account, role):
    found = jmap(server, cookie, [["Mailbox/get", {"accountId": account}, "m"]])
    return next(m["id"] for m in found[0][1]["list"] if m["role"] == role)


def emails(server, cookie, account, role="inbox"):
    """{subject: email} of a mailbox, with security, preview and blobId."""
    box = mailbox(server, cookie, account, role)
    found = jmap(server, cookie, [
        ["Email/query", {"accountId": account, "filter": {"inMailbox": box}}, "q"],
        ["Email/get", {"accountId": account,
                       "properties": ["subject", "security", "preview", "blobId", "hasAttachment"],
                       "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "g"],
    ])
    return {e["subject"]: e for e in found[1][1]["list"]}


def download(server, cookie, account, blob):
    status, _, data = request(server, "GET",
                              f"/jmap/download/{account}/{blob}/m.eml?type=message/rfc822",
                              cookie=cookie)
    check(status == 200, f"download of {blob}")
    return data


def eventually(probe, what, seconds=20):
    deadline = time.time() + seconds
    while True:
        value = probe()
        if value or time.time() > deadline:
            check(value, what)
            return value
        time.sleep(0.25)


def split(raw):
    """(top-level header block, the rest) at the first empty line."""
    at = raw.index(b"\r\n\r\n")
    return raw[:at + 2], raw[at + 4:]


def rewrite(raw, **fields):
    """The message with these top-level header fields replaced (the
    fixtures' fields are single lines); the body is untouched."""
    head, body = split(raw)
    names = {k.replace("_", "-").lower(): v for k, v in fields.items()}
    lines = []
    for line in head.split(b"\r\n"):
        name = line.split(b":", 1)[0].decode(errors="replace").lower()
        if name in names and not line[:1].isspace():
            line = f"{line.split(b':', 1)[0].decode()}: {names.pop(name)}".encode()
        lines.append(line)
    return b"\r\n".join(lines) + b"\r\n" + body


def send25(server, mail_from, rcpt, raw):
    with smtplib.SMTP(e2e.HOST, server.smtp_port, local_hostname="client.test", timeout=10) as smtp:
        smtp.ehlo("client.test")
        smtp.starttls(context=e2e.tls_context())
        smtp.ehlo("client.test")
        smtp.sendmail(mail_from, [rcpt], raw)


def send587(server, rcpts, raw):
    with smtplib.SMTP(e2e.HOST, server.submission_port, local_hostname="client.test",
                      timeout=10) as smtp:
        smtp.ehlo("client.test")
        smtp.starttls(context=e2e.tls_context())
        smtp.ehlo("client.test")
        smtp.login(ANA, PASSWORD)
        smtp.sendmail(ANA, rcpts, raw)


# --- the tests ---------------------------------------------------------------

def test_session(server, ana):
    print("session: the crypto capability")
    cookie, _ = ana
    status, _, data = request(server, "GET", "/jmap/session", cookie=cookie)
    session = json.loads(data)
    check(CRYPTO in session["capabilities"], "the session announces crypto")
    own = next(iter(session["accounts"].values()))["accountCapabilities"][CRYPTO]
    check(DOMAIN in own["wkdDomains"], f"{DOMAIN} is a WKD domain")


def upload_key(server, ana):
    cookie, account = ana
    armored = (FIXTURES / "gpg-ed25519.asc").read_text()
    set_ = jmap(server, cookie, [["CryptoKey/set", {"accountId": account, "create": {
        "k1": {"type": "openpgp", "publicKey": armored, "publish": True}}}, "0"]])[0][1]
    created = set_["created"]["k1"]
    check(created["addresses"] == [ANA], "the key binds Ana's address only")
    check(created["isDefault"] and created["status"] == "active", "first key: default, active")
    return created["id"]


def wkd_get(server, path, host, method="GET"):
    return request(server, method, path, headers={"Host": host})


def test_wkd(server, ana, root):
    print("WKD: both methods, policy, HEAD, CORS, 404s")
    key_id = upload_key(server, ana)
    hashed = wkd_hash("Ana")
    advanced = f"/.well-known/openpgpkey/{DOMAIN}/hu/{hashed}?l=ana"
    status, headers, body = wkd_get(server, advanced, f"openpgpkey.{DOMAIN}")
    check(status == 200, "advanced method: 200")
    check(headers.get("content-type") == "application/octet-stream", "binary content type")
    check(headers.get("access-control-allow-origin") == "*", "CORS: *")
    check(headers.get("cache-control") == "public, max-age=3600", "cacheable for an hour")
    tags = [tag for tag, _ in packets(body)]
    check(tags[0] == 6 and 14 in tags and 2 in tags, f"a certificate with a subkey ({tags})")
    check(user_ids(body) == [f"Ana García <{ANA}>"], "cut to the address asked for")
    original = dearmor((FIXTURES / "gpg-ed25519.asc").read_bytes())
    check(len(user_ids(original)) == 2, "the uploaded key had two user IDs")

    status, _, direct = wkd_get(server, f"/.well-known/openpgpkey/hu/{hashed}", f"{DOMAIN}:443")
    check(status == 200 and direct == body, "direct method from Host: the same key")
    status, headers, head = wkd_get(server, f"/.well-known/openpgpkey/hu/{hashed}", DOMAIN, "HEAD")
    check(status == 200 and head == b"" and headers.get("content-length") == str(len(body)),
          "HEAD: headers and Content-Length, no body")
    for path, host in [("/.well-known/openpgpkey/policy", DOMAIN),
                       (f"/.well-known/openpgpkey/{DOMAIN}/policy", f"openpgpkey.{DOMAIN}")]:
        status, _, policy = wkd_get(server, path, host)
        check(status == 200 and policy == b"", f"{path}: empty policy")
    status, _, _ = wkd_get(server, f"/.well-known/openpgpkey/hu/{wkd_hash('bob')}", DOMAIN)
    check(status == 404, "an address without a published key: 404")
    status, _, _ = wkd_get(server, "/.well-known/openpgpkey/submission-address", DOMAIN)
    check(status == 404, "no submission protocol: 404")

    cookie, account = ana
    jmap(server, cookie, [["CryptoKey/set", {"accountId": account,
                                             "update": {key_id: {"publish": False}}}, "0"]])
    status, _, _ = wkd_get(server, advanced, f"openpgpkey.{DOMAIN}")
    check(status == 404, "an unpublished key: 404")
    jmap(server, cookie, [["CryptoKey/set", {"accountId": account,
                                             "update": {key_id: {"publish": True}}}, "0"]])

    def admin(on):
        status, _, data = request(server, "PATCH", f"/api/admin/domains/{DOMAIN}",
                                  json.dumps({"wkd": on}),
                                  {"Content-Type": "application/json"}, root[0])
        check(status == 200 and json.loads(data)["wkd"] is on, f"admin turns WKD {'on' if on else 'off'}")

    admin(False)
    status, _, _ = wkd_get(server, "/.well-known/openpgpkey/policy", DOMAIN)
    check(status == 404, "WKD off for the domain: policy is 404")
    status, _, _ = wkd_get(server, advanced, f"openpgpkey.{DOMAIN}")
    check(status == 404, "WKD off for the domain: keys are 404")
    admin(True)
    status, _, data = request(server, "GET", f"/api/admin/domains/{DOMAIN}/dns", cookie=root[0])
    check(any(r["purpose"] == "wkd" for r in json.loads(data)), "the DNS list has the wkd record")


def test_directory(server, bob):
    print("the directory: Ana's published key reaches the GAL")
    cookie, account = bob

    def published():
        found = jmap(server, cookie, [["ContactKey/get", {"accountId": account,
                                                          "addresses": [ANA]}, "0"]])[0][1]
        return [k for k in found["list"][ANA] if k["source"] == "directory"]

    keys = eventually(published, "Bob sees a directory key for Ana")
    check(keys[0]["mediaType"] == "application/pgp-keys", "as application/pgp-keys")
    data = base64.b64decode(keys[0]["data"])
    check(user_ids(data) == [f"Ana García <{ANA}>"], "cut to her login")


def test_lookup(server, bob, wkd):
    print("KeyLookup/get: a local user and a remote WKD")
    cookie, account = bob
    found = jmap(server, cookie, [["KeyLookup/get", {"accountId": account,
        "addresses": [ANA, "bo@remote.test"], "types": ["openpgp"]}, "0"]])[0][1]["list"]
    local, remote = found
    check([c["source"] for c in local["candidates"]] == ["local"], "Ana: the local key")
    check(local["wkd"] == "skipped", "Ana: no remote lookup for a local user")
    check(local["contacts"] == "used", "contacts are consulted")
    check(remote["wkd"] == "found", "Bo: WKD found")
    sources = [c["source"] for c in remote["candidates"]]
    check("wkd" in sources, f"Bo: a WKD candidate ({sources})")
    check(any(host == "openpgpkey.remote.test" and path.startswith(
        "/.well-known/openpgpkey/remote.test/hu/") for host, path in wkd.requests),
        "the advanced method was asked")
    again = jmap(server, cookie, [["KeyLookup/get", {"accountId": account,
        "addresses": ["bo@remote.test"], "remote": False}, "0"]])[0][1]["list"][0]
    check(again["wkd"] == "cached", "the second lookup comes from the cache")


def autocrypt_message(sender, subject):
    key = dearmor((FIXTURES / "gpg-rsa3072.asc").read_bytes())
    data = base64.b64encode(key).decode()
    folded = "\r\n ".join(data[i:i + 72] for i in range(0, len(data), 72))
    return (f"From: Bo <{sender}>\r\nTo: x@{DOMAIN}\r\nSubject: {subject}\r\n"
            f"Date: {e2e.email.utils.formatdate()}\r\n"
            f"Message-ID: <{subject}@remote.test>\r\n"
            f"Autocrypt: addr={sender}; prefer-encrypt=mutual; keydata=\r\n {folded}\r\n"
            "\r\nhola\r\n").encode()


def peer_keys(server, user):
    cookie, account = user
    return jmap(server, cookie, [["PeerKey/get", {"accountId": account}, "0"]])[0][1]["list"]


def test_autocrypt(server, ana, bob):
    print("Autocrypt: collected from an aligned sender only")
    # SPF fails for the envelope domain and nothing aligns with From.
    send25(server, "x@loose.test", ANA, autocrypt_message("bo@remote.test", "autocrypt-forged"))
    # remote.test authorizes this client: SPF passes and aligns.
    send25(server, "bo@remote.test", BOB, autocrypt_message("bo@remote.test", "autocrypt-genuine"))
    keys = eventually(lambda: [k for k in peer_keys(server, bob) if k["source"] == "autocrypt"],
                      "Bob collected Bo's key from the genuine message")
    check(keys[0]["email"] == "bo@remote.test", "for bo@remote.test")
    check(keys[0]["autocrypt"]["preferEncrypt"] == "mutual", "with prefer-encrypt=mutual")
    check(not peer_keys(server, ana), "nothing collected from the forged message")


def test_pass_through(server, ana, bob):
    print("pass-through: bytes after the header block, three ways in, two ways out")
    ana_cookie, ana_account = ana
    bob_cookie, bob_account = bob
    identity = jmap(server, ana_cookie, [["Identity/get", {"accountId": ana_account}, "0"]])[0][1]
    identity = next(i["id"] for i in identity["list"] if i["email"] == ANA)
    drafts = mailbox(server, ana_cookie, ana_account, "drafts")
    originals = {}
    for name in MESSAGES:
        raw = (FIXTURES / "messages" / f"{name}.eml").read_bytes()
        originals[name] = split(raw)[1]
        # Port 25: from the outside to Ana.
        send25(server, "eva@remote.test", ANA, rewrite(
            raw, From="Eva <eva@remote.test>", To=ANA, Subject=f"{name} via 25",
            Message_ID=f"<{name}-25@remote.test>"))
        # Port 587: Ana to Bob and to the outside.
        send587(server, [BOB, CARL], rewrite(
            raw, To=f"{BOB}, {CARL}", Subject=f"{name} via 587",
            Message_ID=f"<{name}-587@{DOMAIN}>"))
        # The webmail's way: upload, Email/import, EmailSubmission/set.
        built = rewrite(raw, To=f"{BOB}, {CARL}", Subject=f"{name} via jmap",
                        Message_ID=f"<{name}-jmap@{DOMAIN}>")
        status, _, data = request(server, "POST", f"/jmap/upload/{ana_account}/", built,
                                  {"Content-Type": "message/rfc822"}, ana_cookie)
        check(status in (200, 201), f"{name}: uploaded")
        blob = json.loads(data)["blobId"]
        done = jmap(server, ana_cookie, [
            ["Email/import", {"accountId": ana_account, "emails": {"d1": {
                "blobId": blob, "mailboxIds": {drafts: True}, "keywords": {"$seen": True}}}}, "0"],
            ["EmailSubmission/set", {"accountId": ana_account, "create": {"s1": {
                "identityId": identity, "emailId": "#d1",
                "envelope": {"mailFrom": {"email": ANA, "parameters": None},
                             "rcptTo": [{"email": BOB, "parameters": None},
                                        {"email": CARL, "parameters": None}]}}}}, "1"],
        ])
        check("d1" in done[0][1].get("created", {}), f"{name}: Email/import created it")
        check("s1" in done[1][1].get("created", {}), f"{name}: submitted")
        imported = download(server, ana_cookie, ana_account, done[0][1]["created"]["d1"]["blobId"])
        check(imported == built, f"{name}: Email/import stored the upload byte for byte")

    expect_ana = {f"{n} via 25": n for n in MESSAGES}
    expect_bob = {f"{n} via {way}": n for n in MESSAGES for way in ("587", "jmap")}
    found = eventually(lambda: (lambda got: got if all(s in got for s in expect_ana) else None)(
        emails(server, ana_cookie, ana_account)), "every port 25 message reached Ana")
    for subject, name in expect_ana.items():
        email = found[subject]
        body = split(download(server, ana_cookie, ana_account, email["blobId"]))[1]
        check(body == originals[name], f"{subject}: body unchanged in the mailbox")
        check(email["security"] == MESSAGES[name], f"{subject}: security {MESSAGES[name]}")
        if MESSAGES[name].endswith("encrypted"):
            check(email["preview"] == "" and email["hasAttachment"] is False,
                  f"{subject}: empty preview, no attachment")
    found = eventually(lambda: (lambda got: got if all(s in got for s in expect_bob) else None)(
        emails(server, bob_cookie, bob_account)), "every 587 and JMAP message reached Bob")
    for subject, name in expect_bob.items():
        body = split(download(server, bob_cookie, bob_account, found[subject]["blobId"]))[1]
        check(body == originals[name], f"{subject}: body unchanged in Bob's mailbox")
        check(found[subject]["security"] == MESSAGES[name], f"{subject}: security at Bob's")

    def outside():
        got = {}
        for _, rcpts, data in server.sink.received():
            if CARL not in rcpts:
                continue
            head, body = split(data)
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"subject:"):
                    got[line.split(b":", 1)[1].strip().decode()] = (head, body)
        return got if all(s in got for s in expect_bob) else None

    sent = eventually(outside, "every message reached the outside SMTP sink", 30)
    for subject, name in expect_bob.items():
        head, body = sent[subject]
        check(body == originals[name], f"{subject}: body unchanged on the wire")
        check(b"\r\nbcc:" not in head.lower(), f"{subject}: no Bcc on the wire")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")

    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = e2e.Server(os.path.abspath(args.binary), workdir, schema.server_url)
            wkd = FakeWkd(workdir)
            wkd.start()
            # The outside: remote.test's WKD host is this script, and
            # loose.test authorizes no sender while publishing no policy.
            server.dns.A = {**server.dns.A, "openpgpkey.remote.test": e2e.HOST,
                            "remote.test": e2e.HOST}
            server.dns.TXT = {**server.dns.TXT, "loose.test": "v=spf1 -all"}
            with open(server.config, "a") as config:
                config.write(f"""
[crypto]
allow_private_fetch = true
nameservers = ["{e2e.HOST}:{server.dns.port}"]
fetch_port = {wkd.port}
fetch_roots = [{e2e.toml_string(wkd.ca)}]
""")
            e2e.toml_values(server.config.read_text(), {
                ("crypto", "nameservers"): [f"{e2e.HOST}:{server.dns.port}"],
                ("crypto", "fetch_port"): wkd.port,
                ("crypto", "fetch_roots"): [str(wkd.ca)],
            })
            try:
                server.admin("domain", "add", DOMAIN)
                for user in (ANA, BOB, ROOT):
                    server.admin("user", "add", user, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("admin", "grant", ROOT)
                server.start()
                ana = e2e.web_login(server, ANA)
                bob = e2e.web_login(server, BOB)
                root = e2e.web_login(server, ROOT)
                test_session(server, ana)
                test_wkd(server, ana, root)
                test_directory(server, bob)
                test_lookup(server, bob, wkd)
                test_autocrypt(server, ana, bob)
                test_pass_through(server, ana, bob)
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                server.stop()
    finally:
        schema.drop()
    print("crypto interop passed")


if __name__ == "__main__":
    main()
