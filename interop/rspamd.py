#!/usr/bin/env python3
"""The Rspamd client (docs/rspamd.md) against a real Rspamd.

This script starts Rspamd and the Redis it keeps its statistics in, in
Docker, on a network of their own, with images pinned by digest. The
controller gets a random password (hashed with `rspamadm pw`). Both ports
are published on 127.0.0.1 only. It then runs the ignored tests of
crates/rp-spam/tests/rspamd_interop.rs, which check:

- `GET /ping` and the controller's `GET /stat` (version, wrong password);
- `POST /checkv2` of a GTUBE message (Rspamd's pre-result: action
  `reject`, `passthrough_module` GTUBE, scored by the total in hybrid mode)
  and of an ordinary message (symbols, suppression);
- `POST /learnspam` twice (the second is "already learned") and with a
  wrong password;
- rspamd mode through `rp_spam::Engine` and `score::plan`.

The containers are removed at the end unless `--keep` is given.

Usage: interop/rspamd.py [--keep]
Standard library only, plus `docker` and `cargo`.
"""

import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# rspamd/rspamd:3.13 (3.13.2) and redis:7-alpine, pinned.
RSPAMD_IMAGE = "rspamd/rspamd@sha256:f20e9228ea498c258afb61d7260f6e0a5f7c7068c676daee0d6572267ce2d96c"
REDIS_IMAGE = "redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"


def docker(*args, check=True, capture=True):
    result = subprocess.run(
        ["docker", *args], check=False, capture_output=capture, text=True
    )
    if check and result.returncode != 0:
        sys.exit(f"docker {' '.join(args[:2])} failed: {result.stderr.strip()}")
    return result.stdout.strip() if capture else ""


def published(container, port):
    """The host port Docker published for a container port."""
    line = docker("port", container, f"{port}/tcp").splitlines()[0]
    return int(line.rsplit(":", 1)[1])


def wait_for(url, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.5)
    sys.exit(f"Rspamd did not answer {url} in {seconds} s")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--keep", action="store_true", help="leave the containers running")
    args = parser.parse_args()

    tag = secrets.token_hex(4)
    network = f"rp-rspamd-{tag}"
    redis = f"rp-rspamd-redis-{tag}"
    rspamd = f"rp-rspamd-{tag}"
    password = secrets.token_urlsafe(18)
    hashed = docker("run", "--rm", RSPAMD_IMAGE, "rspamadm", "pw", "-p", password).splitlines()[-1]

    with tempfile.TemporaryDirectory(prefix="rp-rspamd-") as tmp:
        local = Path(tmp) / "local.d"
        local.mkdir()
        (local / "worker-controller.inc").write_text(
            f'password = "{hashed}";\nenable_password = "{hashed}";\n'
        )
        (local / "redis.conf").write_text(f'servers = "{redis}:6379";\n')
        local.chmod(0o755)
        for file in local.iterdir():
            file.chmod(0o644)
        try:
            docker("network", "create", network)
            docker("run", "-d", "--name", redis, "--network", network, REDIS_IMAGE)
            docker(
                "run", "-d", "--name", rspamd, "--network", network,
                "-p", "127.0.0.1::11333", "-p", "127.0.0.1::11334",
                "-v", f"{local}:/etc/rspamd/local.d:ro",
                RSPAMD_IMAGE,
            )
            worker = f"http://127.0.0.1:{published(rspamd, 11333)}"
            controller = f"http://127.0.0.1:{published(rspamd, 11334)}"
            wait_for(f"{worker}/ping")
            print(f"Rspamd {worker} (controller {controller})", flush=True)
            env = {
                **os.environ,
                "RUSTPOST_TEST_RSPAMD_URL": worker,
                "RUSTPOST_TEST_RSPAMD_CONTROLLER_URL": controller,
                "RUSTPOST_TEST_RSPAMD_PASSWORD": password,
            }
            result = subprocess.run(
                [
                    "cargo", "test", "-p", "rp-spam", "--test", "rspamd_interop",
                    "--", "--ignored", "--test-threads=1",
                ],
                cwd=ROOT, env=env, check=False,
            )
            if result.returncode != 0:
                print(docker("logs", "--tail", "40", rspamd, check=False), file=sys.stderr)
                sys.exit("the Rspamd interop tests failed")
            print("Rspamd interop: ok")
        finally:
            if not args.keep:
                docker("rm", "-f", rspamd, redis, check=False)
                docker("network", "rm", network, check=False)


if __name__ == "__main__":
    main()
