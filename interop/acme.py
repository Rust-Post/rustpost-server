#!/usr/bin/env python3
"""Built-in certificates against a real ACME authority (docs/acme.md 10).

Runs Pebble, Let's Encrypt's test authority, from its pinned Docker image,
and a server with `[tls] managed = true` from interop/e2e.py's harness. The
server's name resolves (through the harness's name server, which Pebble
asks too) to the address Pebble reaches this machine on, and Pebble
validates on the server's HTTPS port (TLS-ALPN-01) or its `acme_listen`
port (HTTP-01). Then, as a black box:

1. Before ACME is chosen the server serves a self-signed certificate.
2. The administrator chooses Pebble in the admin API; the first certificate
   is ordered, validated with TLS-ALPN-01 and installed, and HTTPS, IMAPS,
   SMTPS and SMTP STARTTLS all serve it without a restart.
3. "Renew now" orders again: a new certificate, the same key (its `3 1 1`
   TLSA value does not change), served everywhere.
4. The challenge switches to HTTP-01 and the next order validates over
   plain HTTP.

Usage: interop/acme.py path/to/rustpost [--postgres URL]
Needs Docker; the `openssl` command, like interop/e2e.py.
"""

import argparse
import http.client
import importlib.util
import json
import os
import platform
import smtplib
import socket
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

IMAGE = (
    "ghcr.io/letsencrypt/pebble@sha256:"
    "0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
)
# Has `getent`, which the distroless Pebble image lacks (Docker Desktop).
GETENT_IMAGE = (
    "dovecot/imaptest@sha256:"
    "34e3a745a033e16faccf03e68309b97311cd2a42d0c377b5d983bd2b88dbf918"
)
HOSTNAME = f"mail.{e2e.DOMAIN}"
ADMIN = e2e.ADMIN
PASSWORD = e2e.PASSWORD
WAIT = 120


def docker_network():
    """How Pebble reaches this machine's loopback, and on what address."""
    if platform.system() == "Linux":
        return ["--network", "host"], "127.0.0.1"
    found = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "getent", GETENT_IMAGE,
         "ahostsv4", "host.docker.internal"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return [], found[0]


def serve_dns_over_tcp(dns):
    """Pebble asks the name server over TCP: answers there what the
    harness's UDP name server answers, on the same port."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((e2e.HOST, dns.port))
    listener.listen()

    def session(conn):
        with conn:
            try:
                while True:
                    size = conn.recv(2, socket.MSG_WAITALL)
                    if len(size) < 2:
                        return
                    query = conn.recv(int.from_bytes(size, "big"), socket.MSG_WAITALL)
                    reply = dns.answer(query)
                    conn.sendall(len(reply).to_bytes(2, "big") + reply)
            except OSError:
                return

    def accept():
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=session, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


class Pebble:
    def __init__(self, workdir, host, dns_port, tls_port, http_port):
        self.workdir = Path(workdir)
        self.port = e2e.free_port()
        management = e2e.free_port()
        network, _ = docker_network()
        config = {"pebble": {
            "listenAddress": f"0.0.0.0:{self.port}",
            "managementListenAddress": f"0.0.0.0:{management}",
            "certificate": "test/certs/localhost/cert.pem",
            "privateKey": "test/certs/localhost/key.pem",
            "httpPort": http_port,
            "tlsPort": tls_port,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": False,
            "retryAfter": {"authz": 1, "order": 1},
            "keyAlgorithm": "ecdsa",
            "profiles": {"default": {"description": "default", "validityPeriod": 7776000}},
        }}
        (self.workdir / "pebble").mkdir()
        (self.workdir / "pebble" / "pebble.json").write_text(json.dumps(config))
        # The root of Pebble's own HTTPS, which the server is told to trust.
        container = subprocess.run(["docker", "create", IMAGE], capture_output=True,
                                   text=True, check=True).stdout.strip()
        try:
            self.roots = self.workdir / "pebble-roots.pem"
            subprocess.run(["docker", "cp", f"{container}:/test/certs/pebble.minica.pem",
                            str(self.roots)], check=True, capture_output=True)
        finally:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        publish = [] if network else ["-p", f"{self.port}:{self.port}"]
        self.container = subprocess.run(
            ["docker", "run", "-d", "--rm", *network, *publish,
             "-v", f"{self.workdir / 'pebble'}:/cfg:ro",
             # Validates at once, and refuses a nonce now and then, as
             # Pebble does by default.
             "-e", "PEBBLE_VA_NOSLEEP=1",
             IMAGE, "-config", "/cfg/pebble.json", "-dnsserver", f"{host}:{dns_port}"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.directory = f"https://localhost:{self.port}/dir"
        context = ssl.create_default_context(cafile=str(self.roots))
        deadline = time.time() + 30
        while True:
            try:
                connection = http.client.HTTPSConnection(
                    "localhost", self.port, context=context, timeout=2)
                # Pebble refuses requests without one (RFC 8555, section 6.1).
                connection.request("GET", "/dir", headers={"User-Agent": "rustpost-interop"})
                if connection.getresponse().status == 200:
                    return
            except OSError:
                pass
            if time.time() > deadline:
                raise RuntimeError(f"Pebble did not start:\n{self.logs()}")
            time.sleep(0.2)

    def logs(self):
        return subprocess.run(["docker", "logs", self.container], capture_output=True,
                              text=True).stdout[-4000:]

    def stop(self):
        subprocess.run(["docker", "rm", "-f", self.container], capture_output=True)


def served(port, starttls=False):
    """The DER of the certificate the listener on `port` serves."""
    context = e2e.tls_context()
    if starttls:
        with smtplib.SMTP(e2e.HOST, port, timeout=10) as smtp:
            smtp.starttls(context=context)
            return smtp.sock.getpeercert(binary_form=True)
    with socket.create_connection((e2e.HOST, port), 10) as raw:
        with context.wrap_socket(raw, server_hostname=HOSTNAME) as tls:
            return tls.getpeercert(binary_form=True)


def everywhere(server):
    """What every TLS listener serves, which must be one certificate."""
    found = {
        "https": served(server.http_port),
        "imaps": served(server.imaps_port),
        "smtps": served(server.submissions_port),
        "smtp starttls": served(server.smtp_port, starttls=True),
    }
    e2e.check(len(set(found.values())) == 1, f"every listener serves one certificate: {found.keys()}")
    return found["https"]


def tls_status(server, cookie):
    response, data = e2e.https(server, "GET", "/api/admin/tls", cookie=cookie)
    e2e.check(response.status == 200, f"GET /api/admin/tls answered {response.status}: {data[:300]}")
    return json.loads(data)


def wait_for_generation(server, cookie, above, pebble):
    deadline = time.time() + WAIT
    while time.time() < deadline:
        status = tls_status(server, cookie)
        certificate = status.get("certificate") or {}
        if (certificate.get("generation") or 0) > above and "Pebble" in certificate.get("issuer", ""):
            return status
        time.sleep(1)
    raise AssertionError(
        f"no new certificate above generation {above} in {WAIT} s; last status:\n"
        f"{json.dumps(status, indent=1)}\nPebble:\n{pebble.logs()}"
    )


def admin(server, cookie, method, path, body=None):
    response, data = e2e.https(server, method, f"/api/admin{path}", body, cookie=cookie)
    e2e.check(response.status == 200, f"{method} {path} answered {response.status}: {data[:400]}")
    return json.loads(data)


def run(server, pebble):
    cookie, _ = e2e.web_login(server, ADMIN)
    status = tls_status(server, cookie)
    e2e.check(status["source"] in ("none", "selfSigned"), f"nothing chosen yet: {status['source']}")
    e2e.check(status["editable"] is True and status["httpChallengeAvailable"] is True,
              "managed mode, with HTTP-01 available")
    placeholder = everywhere(server)
    # Managed mode serves TLS, so autoconfiguration is on as with files.
    response, _ = e2e.https(
        server, "GET", f"/mail/config-v1.1.xml?emailaddress={ADMIN}")
    e2e.check(response.status == 200, f"autoconfig answers in managed mode: {response.status}")
    print("1. a self-signed certificate is served before ACME is chosen")

    settings = {
        "directory": pebble.directory, "contact": f"postmaster@{e2e.DOMAIN}",
        "challenge": "tls-alpn-01", "keyType": "ecdsa-p256", "names": [],
        "agreeTerms": True, "eab": None,
    }
    admin(server, cookie, "PUT", "/tls/acme", settings)
    first = wait_for_generation(server, cookie, 0, pebble)
    e2e.check(first["source"] == "acme", "the source is acme")
    e2e.check(first["certificate"]["names"] == [HOSTNAME], f"names: {first['certificate']['names']}")
    e2e.check(first["certificate"]["tlsa"] == first["keys"]["current"]["tlsa"],
              "the served certificate has the current key")
    issued = everywhere(server)
    e2e.check(issued != placeholder, "the listeners serve the new certificate, no restart")
    print("2. TLS-ALPN-01: issued and served on HTTPS, IMAPS, SMTPS and STARTTLS")

    admin(server, cookie, "POST", "/tls/acme/renew", {})
    second = wait_for_generation(server, cookie, first["certificate"]["generation"], pebble)
    e2e.check(second["certificate"]["tlsa"] == first["certificate"]["tlsa"],
              "a renewal keeps the key (rule 10)")
    renewed = everywhere(server)
    e2e.check(renewed != issued, "the renewed certificate is served")
    print("3. renew now: a new certificate with the same key, served everywhere")

    admin(server, cookie, "PUT", "/tls/acme", {**settings, "challenge": "http-01"})
    admin(server, cookie, "POST", "/tls/acme/renew", {})
    third = wait_for_generation(server, cookie, second["certificate"]["generation"], pebble)
    e2e.check(third["acme"]["challenge"] == "http-01", "the challenge is http-01")
    e2e.check(everywhere(server) != renewed, "the HTTP-01 certificate is served")
    print("4. HTTP-01: issued over the acme_listen port and served")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    failed = False
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = e2e.Server(os.path.abspath(args.binary), workdir, schema.server_url)
            _, host = docker_network()
            # The server's name, for the server's preflight and for Pebble.
            server.dns.A = {**server.dns.A, HOSTNAME: host}
            serve_dns_over_tcp(server.dns)
            acme_http_port = e2e.free_port()
            text = server.config.read_text()
            tls_start = text.index("[tls]\n")
            tls_end = text.index("[smtp]\n")
            pebble = Pebble(workdir, host, server.dns.port, server.http_port, acme_http_port)
            try:
                text = (
                    text[:tls_start]
                    + f"[tls]\nmanaged = true\nacme_roots = {e2e.toml_string(pebble.roots)}\n"
                    + text[tls_end:]
                ).replace(
                    f'[http]\nlisten = "{e2e.HOST}:{server.http_port}"\n',
                    f'[http]\nlisten = "0.0.0.0:{server.http_port}"\n'
                    f'acme_listen = "0.0.0.0:{acme_http_port}"\n',
                )
                e2e.check("acme_listen" in text, "the [http] section was rewritten")
                server.config.write_text(text)
                server.admin("domain", "add", e2e.DOMAIN)
                server.admin("user", "add", ADMIN, "--admin", env={"RUSTPOST_PASSWORD": PASSWORD})
                server.start()
                run(server, pebble)
                print("acme: all passed")
            except BaseException:
                failed = True
                raise
            finally:
                server.stop()
                pebble.stop()
                if failed:
                    sys.stdout.write((Path(workdir) / "server.log").read_text()[-6000:])
    finally:
        schema.drop()


if __name__ == "__main__":
    main()
