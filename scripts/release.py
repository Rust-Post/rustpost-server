#!/usr/bin/env python3
"""The version of a release, in every file that carries it.

  prepare VERSION   write VERSION in those files, for a release pull request
  check VERSION     fail unless all of them carry VERSION already
  notes VERSION     print the top of the GitHub release's notes

VERSION is 1.2.3, or 1.2.3-alpha.1, -beta.1 or -rc.1 for a prerelease, with no
leading v. How a release is made: docs/releasing.md.
"""

import argparse
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION = re.compile(
    rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(alpha|beta|rc)\.[1-9][0-9]*)?"
)

# Where the version is written. Each pattern matches once in its file, with the
# version as its second group.
PLACES = [
    ("Cargo.toml", r'(?m)^(version = ")([^"]+)(")$'),
    ("deploy/helm/rustpost/Chart.yaml", r"(?m)^(version: )(\S+)()$"),
    ("deploy/helm/rustpost/Chart.yaml", r'(?m)^(appVersion: ")([^"]+)(")$'),
    ("deploy/compose.image.yaml", r"(/rustpost-server:)([\w.-]+)(\})"),
    ("deploy/.env.example", r"(?m)^(# RUSTPOST_IMAGE=\S+/rustpost-server:)(\S+)()$"),
]

STAGES = {
    "alpha": "**This is an alpha version.** Features are missing and anything may "
    "still change, the storage format included. Try it on a test domain, and do "
    "not use it for real mail yet.",
    "beta": "**This is a beta version,** for testing. Expect bugs, and keep "
    "backups of everything.",
    "rc": "**This is a release candidate.** It becomes the release unless a "
    "serious bug turns up.",
}


class Problem(Exception):
    pass


def stage(version):
    """alpha, beta or rc; None for a stable version."""
    match = VERSION.fullmatch(version)
    if not match:
        raise Problem(f"{version!r} is not a version like 1.2.3 or 1.2.3-alpha.1")
    return match[1]


def find(text, path, pattern):
    matches = list(re.finditer(pattern, text))
    if len(matches) != 1:
        raise Problem(f"{path}: {pattern} matches {len(matches)} times, not once")
    return matches[0]


def mismatches(root, version):
    """What does not carry the version, one line each."""
    stage(version)
    for path, pattern in PLACES:
        found = find((root / path).read_text(), path, pattern)[2]
        if found != version:
            yield f"{path} has {found}, not {version}"
    # Either of these would win over the chart's appVersion.
    path = "deploy/helm/rustpost/values.yaml"
    for key in ["tag", "digest"]:
        pattern = rf'(?m)^(  {key}: )"?([^"\n]*)"?()$'
        if value := find((root / path).read_text(), path, pattern)[2]:
            yield f"{path} has the image {key} {value}, which must be empty"
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    for package in lock["package"]:
        # A package without a source is one of this workspace.
        if "source" not in package and package["version"] != version:
            yield f"Cargo.lock has {package['name']} {package['version']}, not {version}"


def prepare(root, version):
    stage(version)
    for path, pattern in PLACES:
        text = (root / path).read_text()
        match = find(text, path, pattern)
        (root / path).write_text(text[: match.start(2)] + version + text[match.end(2) :])
    # Of the lock file, only the workspace's own packages.
    subprocess.run(["cargo", "update", "--quiet", "--workspace"], cwd=root, check=True)


def notes(version, image, digest, owner):
    warning = STAGES.get(stage(version))
    identity = (
        f"https://github.com/{owner}/rustpost-server"
        f"/.github/workflows/publish.yml@refs/tags/v{version}"
    )
    parts = [f"> {warning}"] if warning else []
    parts += [
        "## Install or update",
        f"The image is `{image}:{version}`, for amd64 and arm64. It includes the "
        "webmail and the admin console of "
        f"[rustpost-web {version}](https://github.com/{owner}/rustpost-web/releases/tag/v{version}). "
        "The files below install this version with Docker Compose (save `env.example` "
        "as `.env`) or Helm: see the [installation guide](https://www.rustpost.org/en/docs/installation/).",
        "Before updating, back up the database and the message bodies. The server "
        "updates its database when it starts, and an earlier version may not run "
        "on it afterwards.",
        "<details><summary>Check the image's signature</summary>",
        "```sh\n"
        f"cosign verify {image}@{digest} \\\n"
        f"  --certificate-identity {identity} \\\n"
        "  --certificate-oidc-issuer https://token.actions.githubusercontent.com\n"
        "```",
        "</details>",
    ]
    return "\n\n".join(parts) + "\n"


def main(argv=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ["prepare", "check", "notes"]:
        command = commands.add_parser(name)
        command.add_argument("version")
    command.add_argument("--image", required=True, help="without a tag")
    command.add_argument("--digest", required=True, help="sha256:…")
    command.add_argument("--owner", required=True, help="GitHub organization")
    args = parser.parse_args(argv)
    try:
        if args.command == "notes":
            print(notes(args.version, args.image, args.digest, args.owner), end="")
            return 0
        if args.command == "prepare":
            prepare(root, args.version)
        problems = list(mismatches(root, args.version))
    except Problem as problem:
        problems = [str(problem)]
    for problem in problems:
        print(f"release: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
