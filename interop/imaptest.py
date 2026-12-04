#!/usr/bin/env python3
"""Stress test of the running binary with imaptest (docs/plan.md M2, 10).

Starts a server with interop/e2e.py's harness and runs Dovecot's imaptest
against its IMAPS port from the pinned Docker image, as a black box: several
clients log in, select, fetch, store, expunge and append at random at the
same time, and imaptest checks that every response agrees with the state it
tracks (flags, sequence numbers, EXPUNGE rules). It runs twice: plainly
(imaptest then uses CONDSTORE, which the server announces) and with QRESYNC.

Any imaptest error fails the run, except one: a FETCH that names a message
another client already expunged and destroyed is answered
`NO [EXPUNGEISSUED]` (RFC 5530), which imaptest counts as a failed command.

With --tests DIR it runs imaptest's scripted tests instead: DIR is the
`src/tests` directory of imaptest's source (github.com/dovecot/imaptest).
Each sends fixed commands and compares the replies, which checks what the
random run cannot: the exact form of ENVELOPE, SEARCH, LIST and LSUB
answers. Tests for capabilities the server does not announce are skipped.

The stress run prints the most memory the server held. --mbox FILE gives
imaptest other messages to APPEND than the generated ones, and
--max-rss-mb N fails the run if the server went over N MB.

Usage: interop/imaptest.py path/to/rustpost [--postgres URL]
       [--clients N] [--seconds S] [--tests DIR] [--mbox FILE]
       [--max-rss-mb N]
Needs Docker; the `openssl` command, like interop/e2e.py.
"""

import argparse
import importlib.util
import os
import platform
import re
import subprocess
import shutil
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

IMAGE = (
    "dovecot/imaptest@sha256:"
    "34e3a745a033e16faccf03e68309b97311cd2a42d0c377b5d983bd2b88dbf918"
)
# Tolerated: see the module docstring.
EXPECTED = re.compile(r"FETCH2? failed: \S+ NO \[EXPUNGEISSUED\]")


def write_mbox(path, count=60):
    """Messages for imaptest to APPEND, of varied sizes."""
    with open(path, "w") as out:
        for i in range(count):
            second = f"{i % 60:02d}"
            out.write(f"From eva@remote.test Mon Nov 30 00:00:{second} 2026\n")
            out.write(
                f"From: Eva <eva@remote.test>\nTo: {e2e.USER}\n"
                f"Subject: imaptest {i}\n"
                f"Date: Mon, 30 Nov 2026 00:00:{second} +0000\n"
                f"Message-ID: <imaptest-{i}@remote.test>\n\n"
            )
            out.write("una linea de prueba\n" * (1 + i % 20) + "\n")


def docker_network():
    """How the container reaches the server on this machine's loopback."""
    if platform.system() == "Linux":
        return ["--network", "host"], "127.0.0.1"
    # Docker Desktop: the host's IPv4 address inside the VM (its IPv6 one
    # does not route). It forwards new connections slowly, so use few
    # clients there.
    found = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "getent", IMAGE,
         "ahostsv4", "host.docker.internal"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return [], found[0]


class PeakMemory:
    """Samples the server's resident memory while imaptest runs."""

    def __init__(self, pid):
        self.pid = pid
        self.peak_kb = 0
        self.error = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.watch, daemon=True)

    def watch(self):
        try:
            while not self.done.wait(0.2):
                out = subprocess.run(["ps", "-o", "rss=", "-p", str(self.pid)],
                                     capture_output=True, text=True).stdout.strip()
                if out.isdigit():
                    self.peak_kb = max(self.peak_kb, int(out))
        except OSError as error:
            self.error = error

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.done.set()
        self.thread.join()

    def check(self, label, max_mb):
        """Fails over `max_mb`, and when there is nothing to compare."""
        if self.error or not self.peak_kb:
            if max_mb:
                raise AssertionError(
                    f"{label}: the server's memory could not be read"
                    + (f": {self.error}" if self.error else ""))
            print("  server memory peak: not measured")
            return
        print(f"  server memory peak: {self.peak_kb // 1024} MB")
        if max_mb and self.peak_kb > max_mb * 1024:
            raise AssertionError(
                f"{label}: server used {self.peak_kb / 1024:.1f} MB, "
                f"over the {max_mb} MB allowed")


def run_imaptest(port, data, clients, seconds, extra):
    network, host = docker_network()
    command = [
        "docker", "run", "--rm", *network, "-v", f"{data}:/data:ro", IMAGE,
        f"host={host}", f"port={port}", "ssl=any-cert",
        f"user={e2e.USER}", f"pass={e2e.PASSWORD}", "mbox=/data/test.mbox",
        f"clients={clients}", f"secs={seconds}", *extra,
    ]
    out = subprocess.run(command, capture_output=True, text=True, timeout=seconds + 300)
    return out.stdout + out.stderr


def run_scripts(port, tests):
    """imaptest's scripted tests (the `src/tests` directory of its source):
    each sends fixed commands and compares the replies."""
    network, host = docker_network()
    command = [
        "docker", "run", "--rm", *network, "-v", f"{tests}:/tests:ro", IMAGE,
        f"host={host}", f"port={port}", "ssl=any-cert",
        f"user={e2e.USER}", f"pass={e2e.PASSWORD}", "test=/tests",
    ]
    out = subprocess.run(command, capture_output=True, text=True, timeout=1800)
    return out.stdout + out.stderr


def check_scripts(output):
    groups = re.search(r"(\d+) test groups: (\d+) failed", output)
    base = re.search(r"base protocol: (\d+)/(\d+) individual commands failed", output)
    extensions = re.search(r"extensions: (\d+)/(\d+) individual commands failed", output)
    if not groups or not base or not extensions:
        print(output[-8000:])
        raise AssertionError("scripted tests: imaptest printed no summary")
    summary = f"{groups.group(0)}; {base.group(0)}; {extensions.group(0)}"
    if int(groups.group(2)) or int(base.group(1)) or int(extensions.group(1)):
        print(output)
        raise AssertionError(f"scripted tests: {summary}")
    if int(base.group(2)) == 0:
        raise AssertionError("scripted tests: imaptest ran no commands")
    print(f"  ok: scripted tests: {summary}")


def check(output, label):
    lines = output.splitlines()
    problems = [
        line for line in lines
        if (line.startswith("Error:") or line.startswith("Panic:"))
        and not EXPECTED.search(line)
    ]
    tolerated = sum(1 for line in lines if EXPECTED.search(line))
    totals = None
    for i, line in enumerate(lines):
        if line.startswith("Totals:"):
            # The first all-numeric line after the header rows.
            for row in lines[i + 1:]:
                fields = row.split()
                if fields and all(field.isdigit() for field in fields):
                    totals = [int(field) for field in fields]
                    break
    if totals is None or sum(totals) == 0:
        problems.append("imaptest ran no commands")
    if problems:
        print(output[-8000:])
        raise AssertionError(f"{label}: " + "; ".join(problems[:10]))
    print(f"  ok: {label}: {sum(totals)} commands, "
          f"{tolerated} FETCH of expunged messages answered NO [EXPUNGEISSUED]")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument(
        "--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"),
        help="database URL (default: RUSTPOST_E2E_POSTGRES_URL)",
    )
    default_clients = 10 if platform.system() == "Linux" else 5
    parser.add_argument("--clients", type=int, default=default_clients)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument(
        "--tests", metavar="DIR",
        help="run imaptest's scripted tests from DIR (src/tests of its "
             "source) instead of the stress test",
    )
    parser.add_argument(
        "--mbox", metavar="FILE",
        help="messages for imaptest to APPEND (default: generated ones)",
    )
    parser.add_argument(
        "--max-rss-mb", type=int, default=0,
        help="fail if the server's resident memory goes over this",
    )
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")

    schema = e2e.Schema(args.postgres)
    try:
        with tempfile.TemporaryDirectory() as workdir, tempfile.TemporaryDirectory() as data:
            os.chmod(data, 0o755)
            if args.mbox:
                shutil.copyfile(args.mbox, Path(data) / "test.mbox")
                os.chmod(Path(data) / "test.mbox", 0o644)
            else:
                write_mbox(Path(data) / "test.mbox")
            server = e2e.Server(os.path.abspath(args.binary), workdir, schema.server_url)
            try:
                server.admin("domain", "add", e2e.DOMAIN)
                server.admin("user", "add", e2e.USER, env={"RUSTPOST_PASSWORD": e2e.PASSWORD})
                server.start()
                if args.tests:
                    print("imaptest scripted tests")
                    check_scripts(run_scripts(server.imaps_port, os.path.abspath(args.tests)))
                    print("imaptest passed")
                    return
                for label, extra in [("imaptest with CONDSTORE", []),
                                     ("imaptest with QRESYNC", ["qresync"])]:
                    print(label)
                    with PeakMemory(server.process.pid) as memory:
                        output = run_imaptest(server.imaps_port, data, args.clients,
                                              args.seconds, extra)
                    check(output, label)
                    memory.check(label, args.max_rss_mb)
            finally:
                server.stop()
    finally:
        schema.drop()
    print("imaptest passed")


if __name__ == "__main__":
    sys.exit(main())
