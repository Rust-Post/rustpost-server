#!/usr/bin/env python3
"""DANE for outgoing mail (docs/dane.md), end to end with real DNSSEC.

This script runs a name server that plays a recursive resolver for a
signed tree of its own: a root, `test.`, the signed `secure.test.` and the
unsigned `plain.test.`, with RSA/SHA-256 keys from `openssl genrsa`,
RRSIGs computed here, NSEC denial and DS records from the parent side.
The server is pointed at it with `[outbound] nameservers`, validates with
`dnssec = "validate"` and trusts the tree's root key through
`dnssec_trust_anchor`, so validation runs exactly as it does against the
real root, only with another key.

All MX hosts are 127.0.0.1, where an SMTP sink offers STARTTLS with one
self-signed certificate. A user submits four messages:

- match.secure.test: its MX host has a TLSA 3 1 1 record of the sink's
  key, so the message arrives over TLS, with the TLSA base domain in SNI,
  and the tracking center says tlsPolicy "dane";
- mismatch.secure.test: the TLSA record names another key, so the message
  is deferred, the sink never sees it, and the policy says "dane-fail";
- absent.secure.test: no TLSA record (an NSEC proves it), so delivery is
  opportunistic;
- plain.test: an unsigned zone whose TLSA record does not match; it is
  ignored and delivery is opportunistic.

`rustpost dns` is also checked to recommend the TLSA record of the
server's own certificate.

Usage: interop/dane.py path/to/rustpost [--postgres URL]
Standard library only, plus the `openssl` command.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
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
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

DOMAIN = e2e.DOMAIN
USER = e2e.USER
ADMIN = e2e.ADMIN
PASSWORD = e2e.PASSWORD
HOST = e2e.HOST
check = e2e.check

TTL = 300
TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28,
    "OPT": 41, "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "TLSA": 52,
}
RSASHA256 = 8
# DER DigestInfo prefix for SHA-256 (RFC 8017, section 9.2).
SHA256_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def labels(name):
    name = name.strip(".").lower()
    return name.split(".") if name else []


def wire(name):
    """A name in canonical wire format: lower case, uncompressed."""
    return b"".join(bytes([len(l)]) + l.encode() for l in labels(name)) + b"\0"


def canonical(name):
    """The sort key of RFC 4034, section 6.1."""
    return [l.encode() for l in reversed(labels(name))]


def under(name, zone):
    """Whether `name` is `zone` or below it."""
    n, z = labels(name), labels(zone)
    return n[len(n) - len(z):] == z if z else True


def type_bitmap(types):
    windows = {}
    for t in types:
        windows.setdefault(t >> 8, set()).add(t & 0xFF)
    out = b""
    for window in sorted(windows):
        bits = bytearray(max(windows[window]) // 8 + 1)
        for low in windows[window]:
            bits[low // 8] |= 0x80 >> (low % 8)
        out += bytes([window, len(bits)]) + bytes(bits)
    return out


class Key:
    """An RSA key pair for one zone, from openssl; signing is done here."""

    def __init__(self, workdir, zone):
        path = Path(workdir) / f"zone-{zone.strip('.') or 'root'}.key"
        subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True, capture_output=True)
        text = subprocess.run(
            ["openssl", "rsa", "-in", path, "-noout", "-text"],
            check=True, capture_output=True, text=True,
        ).stdout

        def number(field):
            match = re.search(rf"^{field}:\s*\n((?:\s+[0-9a-f:]+\n)+)", text, re.M)
            return int(re.sub(r"[\s:]", "", match.group(1)), 16)

        self.n = number("modulus")
        self.d = number("privateExponent")
        n_bytes = self.n.to_bytes((self.n.bit_length() + 7) // 8, "big")
        self.public = b"\x03" + (65537).to_bytes(3, "big") + n_bytes
        self.dnskey = struct.pack("!HBB", 257, 3, RSASHA256) + self.public
        acc = 0
        for i, byte in enumerate(self.dnskey):
            acc += byte if i & 1 else byte << 8
        acc += (acc >> 16) & 0xFFFF
        self.tag = acc & 0xFFFF

    def sign(self, data):
        size = (self.n.bit_length() + 7) // 8
        info = SHA256_INFO + hashlib.sha256(data).digest()
        block = b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
        return pow(int.from_bytes(block, "big"), self.d, self.n).to_bytes(size, "big")


class Zone:
    def __init__(self, apex, key):
        self.apex = apex
        self.key = key
        # (owner, type) -> [rdata], and the RRSIG rdata once signed.
        self.sets = {}
        self.sigs = {}

    def add(self, owner, kind, rdata):
        self.sets.setdefault((owner.strip(".").lower(), kind), []).append(rdata)

    def owners(self):
        return sorted({owner for owner, _ in self.sets}, key=canonical)

    def exists(self, name):
        return any(under(owner, name) for owner, _ in self.sets)

    def signature(self, owner, kind, rdatas):
        now = int(time.time())
        head = struct.pack(
            "!HBBIIIH", kind, RSASHA256, len(labels(owner)), TTL,
            now + 3 * 86400, now - 3600, self.key.tag,
        ) + wire(self.apex)
        records = b"".join(
            wire(owner) + struct.pack("!HHIH", kind, 1, TTL, len(rd)) + rd
            for rd in sorted(rdatas)
        )
        return head + self.key.sign(head + records)


class Tree:
    """The signed tree and the answers a recursive resolver would give."""

    def __init__(self, workdir, zones):
        # zones: [(apex, signed)], parents first.
        self.zones = [Zone(apex, Key(workdir, apex) if signed else None) for apex, signed in zones]

    def zone_of(self, name, kind=None):
        """The deepest zone holding `name`; DS from the parent of a cut."""
        candidates = [
            z for z in self.zones
            if under(name, z.apex)
            and not (kind == TYPES["DS"] and labels(name) == labels(z.apex) and labels(z.apex))
        ]
        return max(candidates, key=lambda z: len(labels(z.apex)))

    def record(self, owner, kind, rdata):
        self.zone_of(owner).add(owner, TYPES[kind], rdata)

    def finish(self):
        for zone in self.zones:
            apex = zone.apex.strip(".")
            ns = f"ns.{apex}" if apex else "ns"
            zone.add(apex, TYPES["SOA"], wire(ns) + wire(f"hostmaster.{apex}") + struct.pack("!IIIII", 1, 3600, 600, 86400, TTL))
            zone.add(apex, TYPES["NS"], wire(ns))
            if zone.key:
                zone.add(apex, TYPES["DNSKEY"], zone.key.dnskey)
            if apex:
                parent = max(
                    (z for z in self.zones if z is not zone and under(apex, z.apex)),
                    key=lambda z: len(labels(z.apex)),
                )
                parent.add(apex, TYPES["NS"], wire(ns))
                if zone.key:
                    digest = hashlib.sha256(wire(apex) + zone.key.dnskey).digest()
                    parent.add(apex, TYPES["DS"], struct.pack("!HBB", zone.key.tag, RSASHA256, 2) + digest)
        for zone in self.zones:
            if not zone.key:
                continue
            cuts = {
                z.apex.strip(".").lower() for z in self.zones
                if z is not zone and under(z.apex, zone.apex)
            }
            owners = zone.owners()
            for i, owner in enumerate(owners):
                following = owners[i + 1] if i + 1 < len(owners) else zone.apex.strip(".")
                types = [t for o, t in zone.sets if o == owner] + [TYPES["RRSIG"], TYPES["NSEC"]]
                zone.add(owner, TYPES["NSEC"], wire(following) + type_bitmap(types))
            for (owner, kind), rdatas in zone.sets.items():
                if kind == TYPES["NS"] and owner in cuts:
                    continue
                zone.sigs[(owner, kind)] = zone.signature(owner, kind, rdatas)
        root = self.zones[0].key
        return f". {TTL} IN DNSKEY 257 3 {RSASHA256} {base64.b64encode(root.public).decode()}\n"

    def rrset(self, zone, owner, kind):
        records = [(owner, kind, rd) for rd in zone.sets[(owner, kind)]]
        if (owner, kind) in zone.sigs:
            records.append((owner, TYPES["RRSIG"], zone.sigs[(owner, kind)]))
        return records

    def covering(self, zone, name):
        owners = [o for o, t in zone.sets if t == TYPES["NSEC"]]
        owners.sort(key=canonical)
        before = [o for o in owners if canonical(o) < canonical(name)]
        return before[-1] if before else owners[-1]

    def answer(self, name, kind):
        """(rcode, answers, authorities) for a query."""
        name = name.strip(".").lower()
        answers = []
        for _ in range(8):
            zone = self.zone_of(name, kind)
            if (name, kind) in zone.sets:
                return 0, answers + self.rrset(zone, name, kind), []
            if kind != TYPES["CNAME"] and (name, TYPES["CNAME"]) in zone.sets:
                answers += self.rrset(zone, name, TYPES["CNAME"])
                target = zone.sets[(name, TYPES["CNAME"])][0]
                name = self.decode_name(target)
                continue
            exists = zone.exists(name)
            authorities = self.rrset(zone, zone.apex.strip("."), TYPES["SOA"])
            if zone.key:
                proofs = []
                if exists:
                    own = (name, TYPES["NSEC"]) in zone.sets
                    proofs.append(name if own else self.covering(zone, name))
                else:
                    encloser = labels(name)[1:]
                    while encloser and not zone.exists(".".join(encloser)):
                        encloser = encloser[1:]
                    proofs.append(self.covering(zone, name))
                    proofs.append(self.covering(zone, ".".join(["*"] + encloser)))
                for owner in dict.fromkeys(proofs):
                    authorities += self.rrset(zone, owner, TYPES["NSEC"])
            return (0 if exists else 3), answers, authorities
        return 2, answers, []

    @staticmethod
    def decode_name(data):
        parts, at = [], 0
        while data[at]:
            parts.append(data[at + 1:at + 1 + data[at]].decode())
            at += data[at] + 1
        return ".".join(parts)


class SignedNameServer(threading.Thread):
    """The tree over UDP and TCP on one port of 127.0.0.1."""

    def __init__(self, tree):
        super().__init__(daemon=True)
        self.tree = tree
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((HOST, 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket()
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((HOST, self.port))
        self.tcp.listen(16)
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def run(self):
        while True:
            query, peer = self.udp.recvfrom(4096)
            try:
                self.udp.sendto(self.respond(query, udp=True), peer)
            except (IndexError, KeyError, ValueError, struct.error, UnicodeError):
                pass

    def serve_tcp(self):
        while True:
            conn, _ = self.tcp.accept()
            threading.Thread(target=self.tcp_session, args=(conn,), daemon=True).start()

    def tcp_session(self, conn):
        try:
            while True:
                head = conn.recv(2, socket.MSG_WAITALL)
                if len(head) < 2:
                    return
                (length,) = struct.unpack("!H", head)
                query = conn.recv(length, socket.MSG_WAITALL)
                reply = self.respond(query, udp=False)
                conn.sendall(struct.pack("!H", len(reply)) + reply)
        except (OSError, IndexError, KeyError, ValueError, struct.error, UnicodeError):
            pass
        finally:
            conn.close()

    def respond(self, query, udp):
        parts, at = [], 12
        while query[at]:
            parts.append(query[at + 1:at + 1 + query[at]].decode("ascii"))
            at += query[at] + 1
        kind, _ = struct.unpack("!HH", query[at + 1:at + 5])
        question = query[12:at + 5]
        rcode, answers, authorities = self.tree.answer(".".join(parts), kind)

        def section(records):
            return b"".join(
                wire(owner) + struct.pack("!HHIH", t, 1, TTL, len(rd)) + rd
                for owner, t, rd in records
            )

        # EDNS with the DO bit, as a validating resolver's upstream answers.
        opt = b"\0" + struct.pack("!HHIH", TYPES["OPT"], 1232, 0x8000, 0)
        rd = query[2] & 0x01
        header = query[:2] + bytes([0x84 | rd, 0x80 | rcode]) + struct.pack(
            "!HHHH", 1, len(answers), len(authorities), 1
        )
        reply = header + question + section(answers) + section(authorities) + opt
        if udp and len(reply) > 1232:
            header = query[:2] + bytes([0x86 | rd, 0x80]) + struct.pack("!HHHH", 1, 0, 0, 0)
            return header + question
        return reply


class TlsSink(threading.Thread):
    """An MX on 127.0.0.1 that offers STARTTLS with `cert` and keeps what
    it receives as (rcpts, over TLS), and the SNI of each handshake."""

    def __init__(self, cert, key):
        super().__init__(daemon=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.context.sni_callback = self.remember_sni
        self.socket = socket.socket()
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((HOST, 0))
        self.socket.listen(16)
        self.port = self.socket.getsockname()[1]
        self.lock = threading.Lock()
        self.messages = []
        self.handshakes = []

    def remember_sni(self, sock, name, _context):
        with self.lock:
            self.handshakes.append(name)

    def run(self):
        while True:
            conn, _ = self.socket.accept()
            threading.Thread(target=self.session, args=(conn,), daemon=True).start()

    def session(self, conn):
        tls = False
        try:
            reader = conn.makefile("rb")

            def reply(text):
                conn.sendall(text.encode() + b"\r\n")

            reply("220 sink.test ESMTP")
            rcpts = []
            while True:
                line = reader.readline()
                if not line:
                    return
                verb = line.decode(errors="replace").strip().split(" ", 1)[0].upper()
                if verb == "EHLO":
                    reply("250-sink.test")
                    reply("250 STARTTLS" if not tls else "250 8BITMIME")
                elif verb == "STARTTLS" and not tls:
                    reply("220 go ahead")
                    conn = self.context.wrap_socket(conn, server_side=True)
                    reader = conn.makefile("rb")
                    tls = True
                elif verb == "MAIL":
                    rcpts = []
                    reply("250 ok")
                elif verb == "RCPT":
                    rcpts.append(re.search(rb"<([^>]*)>", line).group(1).decode())
                    reply("250 ok")
                elif verb == "DATA":
                    reply("354 go ahead")
                    while reader.readline() not in (b".\r\n", b".\n", b""):
                        pass
                    with self.lock:
                        self.messages.append((rcpts, tls))
                    reply("250 queued")
                elif verb == "QUIT":
                    reply("221 bye")
                    return
                else:
                    reply("250 ok")
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def received(self, rcpt):
        with self.lock:
            return [m for m in self.messages if rcpt in m[0]]


def openssl_certificate(workdir, name, cn):
    cert, key = Path(workdir) / f"{name}.pem", Path(workdir) / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", f"/CN={cn}"],
        check=True, capture_output=True,
    )
    return cert, key


def tlsa_3_1_1(cert):
    """`3 1 1 <SHA-256 of the SubjectPublicKeyInfo>` of a PEM certificate."""
    pem = subprocess.run(
        ["openssl", "x509", "-in", cert, "-noout", "-pubkey"],
        check=True, capture_output=True, text=True,
    ).stdout
    der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
    return f"3 1 1 {hashlib.sha256(der).hexdigest()}"


def tlsa_rdata(text):
    usage, selector, matching, data = text.split()
    return bytes([int(usage), int(selector), int(matching)]) + bytes.fromhex(data)


def build_tree(workdir, ours):
    other = "3 1 1 " + "01" * 32
    tree = Tree(workdir, [(".", True), ("test.", True), ("secure.test.", True), ("plain.test.", False)])
    for domain, host, tlsa in [
        ("match.secure.test", "mx.match.secure.test", ours),
        ("mismatch.secure.test", "mx.mismatch.secure.test", other),
        ("absent.secure.test", "mx.absent.secure.test", None),
        ("plain.test", "mx.plain.test", other),
    ]:
        tree.record(domain, "MX", struct.pack("!H", 10) + wire(host))
        tree.record(host, "A", socket.inet_aton(HOST))
        if tlsa:
            tree.record(f"_25._tcp.{host}", "TLSA", tlsa_rdata(tlsa))
    return tree


def submit(server, rcpt):
    message = f"From: {USER}\r\nTo: {rcpt}\r\nSubject: dane {rcpt}\r\n\r\nhola\r\n"
    with smtplib.SMTP_SSL(
        HOST, server.submissions_port, local_hostname="client.test",
        timeout=10, context=e2e.tls_context(),
    ) as smtp:
        smtp.login(USER, PASSWORD)
        smtp.sendmail(USER, [rcpt], message.encode())


def attempts(server, cookie, rcpt):
    """The attempt events of the message to `rcpt`, oldest first."""
    response, data = e2e.https(
        server, "GET", f"/api/admin/tracking/messages?direction=outbound&q={urllib.parse.quote(rcpt)}", cookie=cookie
    )
    items = json.loads(data)["items"] if response.status == 200 else []
    if not items:
        return []
    response, data = e2e.https(
        server, "GET", f"/api/admin/tracking/messages/{items[0]['id']}", cookie=cookie
    )
    events = json.loads(data)["events"] if response.status == 200 else []
    return [e for e in events if e["kind"] == "attempt"]


def eventually(probe, ready, seconds=20):
    deadline = time.time() + seconds
    while True:
        value = probe()
        if ready(value) or time.time() > deadline:
            return value
        time.sleep(0.2)


def test_delivery(server, sink):
    print("outbound DANE against a signed tree")
    cases = {
        "eva@match.secure.test": "dane",
        "eva@mismatch.secure.test": "dane-fail",
        "eva@absent.secure.test": "opportunistic",
        "eva@plain.test": "opportunistic",
    }
    for rcpt in cases:
        submit(server, rcpt)
    response, _ = e2e.https(server, "POST", "/api/auth/login", {"username": ADMIN, "password": PASSWORD})
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]

    for rcpt, policy in cases.items():
        seen = eventually(lambda: attempts(server, cookie, rcpt), lambda found: found)
        check(seen, f"{rcpt}: an attempt is traced")
        last = seen[-1]
        got = last.get("tlsPolicy") or ""
        if policy == "dane-fail":
            check(last["result"] == "deferred", f"{rcpt}: deferred ({last['reply']})")
            check(got.startswith("dane-fail: ") and "TLSA" in got, f"{rcpt}: tlsPolicy says why ({got})")
            check(not sink.received(rcpt), f"{rcpt}: the sink never got it")
        else:
            check(last["result"] == "delivered", f"{rcpt}: delivered ({last['reply']})")
            check(got == policy, f"{rcpt}: tlsPolicy {policy} ({got})")
            arrived = sink.received(rcpt)
            check(arrived and arrived[0][1], f"{rcpt}: arrived over TLS")
    with sink.lock:
        names = list(sink.handshakes)
    check("mx.match.secure.test" in names, f"SNI carries the TLSA base domain ({names})")


def test_cli(server, binary, cert):
    print("rustpost dns recommends the server's TLSA record")
    printed = subprocess.run(
        [binary, "--config", server.config, "dns", DOMAIN],
        check=True, capture_output=True, text=True,
    ).stdout
    expected = f"_25._tcp.mail.{DOMAIN}. TLSA {tlsa_3_1_1(cert)}"
    check(expected in printed.splitlines(), f"prints {expected}")
    check(f"; {DOMAIN}. DS:" in printed, "and says to sign the zone")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    binary = os.path.abspath(args.binary)
    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    try:
        with tempfile.TemporaryDirectory() as workdir:
            sink_cert, sink_key = openssl_certificate(workdir, "sink", "mx.match.secure.test")
            sink = TlsSink(sink_cert, sink_key)
            sink.start()
            tree = build_tree(workdir, tlsa_3_1_1(sink_cert))
            anchor = Path(workdir) / "trust-anchor.txt"
            anchor.write_text(tree.finish())
            dns = SignedNameServer(tree)
            dns.start()

            server = e2e.Server(binary, workdir, schema.server_url)
            text = server.config.read_text()
            text = text[: text.index("[outbound]")] + (
                f"[outbound]\nnameservers = [\"{HOST}:{dns.port}\"]\nsmtp_port = {sink.port}\n"
                f"allow_loopback = true\ndane = true\ndnssec = \"validate\"\n"
                f"dnssec_trust_anchor = {e2e.toml_string(anchor)}\n"
            )
            server.config.write_text(text)
            e2e.toml_values(server.config.read_text(), {
                ("outbound", "nameservers"): [f"{HOST}:{dns.port}"],
                ("outbound", "smtp_port"): sink.port,
                ("outbound", "dnssec_trust_anchor"): str(anchor),
            })
            try:
                server.admin("domain", "add", DOMAIN)
                server.admin("user", "add", USER, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("user", "add", ADMIN, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.admin("admin", "grant", ADMIN)
                server.start()
                test_delivery(server, sink)
                test_cli(server, binary, Path(workdir) / "cert.pem")
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                server.stop()
    finally:
        schema.drop()
    print("dane passed")


if __name__ == "__main__":
    main()
