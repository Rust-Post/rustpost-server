#!/usr/bin/env python3
"""Fails if the dependency graph contains Stalwart server code.

Stalwart's published libraries (mail-parser and others) are permissively
licensed and allowed. Its server crates are not: see docs/PROVENANCE.md.

Reads `cargo metadata --format-version 1` from stdin.
"""

import json
import sys


def violations(metadata):
    for package in metadata["packages"]:
        name, source = package["name"], package.get("source") or ""
        license_ = package.get("license") or ""
        if name.startswith("stalwart"):
            yield f"{name}: Stalwart server crate"
        if "LicenseRef-SEL" in license_:
            yield f"{name}: Stalwart Enterprise License"
        if "github.com/stalwartlabs/stalwart" in source:
            yield f"{name}: comes from the Stalwart monorepo"


def main():
    found = sorted(set(violations(json.load(sys.stdin))))
    for problem in found:
        print(f"provenance violation: {problem}", file=sys.stderr)
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
