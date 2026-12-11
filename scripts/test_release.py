#!/usr/bin/env python3
"""Tests of release.py: python3 -I scripts/test_release.py"""

import contextlib
import importlib.util
import io
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
# -I leaves this directory out of the import path.
spec = importlib.util.spec_from_file_location("release", HERE / "release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

VALUES = "deploy/helm/rustpost/values.yaml"
FILES = sorted({path for path, _ in release.PLACES} | {"Cargo.lock", VALUES})


class Version(unittest.TestCase):
    def test_accepted(self):
        for version, stage in [
            ("0.1.0", None),
            ("10.20.30", None),
            ("0.1.0-alpha.1", "alpha"),
            ("1.0.0-beta.12", "beta"),
            ("1.0.0-rc.1", "rc"),
        ]:
            self.assertEqual(release.stage(version), stage)

    def test_refused(self):
        for version in [
            "", "v0.1.0", "0.1", "0.1.0.0", "00.1.0", "0.1.0-alpha", "0.1.0-alpha.0",
            "0.1.0-alpha1", "0.1.0-gamma.1", "0.1.0+build", "0.1.0-alpha.1\n",
            "0.1.0 ", "0.1.0;id", "edge",
        ]:  # fmt: skip
            with self.assertRaises(release.Problem, msg=version):
                release.stage(version)


class Tree(unittest.TestCase):
    """On a copy of the real files, so a moved or reworded one fails here."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        for path in FILES:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(release.ROOT / path, self.root / path)

    def run_command(self, *argv):
        errors = io.StringIO()
        with (
            mock.patch.object(subprocess, "run", self.cargo_update),
            contextlib.redirect_stderr(errors),
        ):
            return release.main(argv, self.root), errors.getvalue()

    def cargo_update(self, command, cwd, check):
        """What cargo does to the lock file, without the other manifests."""
        self.assertEqual(command, ["cargo", "update", "--quiet", "--workspace"])
        self.assertEqual((cwd, check), (self.root, True))
        manifest = (self.root / "Cargo.toml").read_text()
        version = release.find(manifest, "Cargo.toml", release.PLACES[0][1])[2]
        path = self.root / "Cargo.lock"
        packages = path.read_text().split("\n\n")
        for index, package in enumerate(packages):
            if package.startswith("[[package]]") and "\nsource = " not in package:
                packages[index] = release.re.sub(
                    r'\nversion = "[^"]+"', f'\nversion = "{version}"', package
                )
        path.write_text("\n\n".join(packages))

    def test_prepared_tree_passes_the_check(self):
        self.assertEqual(self.run_command("prepare", "9.8.7-alpha.6"), (0, ""))
        self.assertEqual(self.run_command("check", "9.8.7-alpha.6"), (0, ""))

    def test_prepare_works_again_on_its_own_result(self):
        for version in ["9.8.7-alpha.6", "9.8.7-beta.1", "9.8.7"]:
            self.assertEqual(self.run_command("prepare", version), (0, ""))
            self.assertEqual(self.run_command("check", version), (0, ""))

    def test_prepare_changes_the_version_and_nothing_else(self):
        before = {path: (self.root / path).read_text().splitlines() for path in FILES}
        self.run_command("prepare", "9.8.7-alpha.6")
        for path in FILES:
            after = (self.root / path).read_text().splitlines()
            self.assertEqual(len(after), len(before[path]), path)
            for old, new in zip(before[path], after):
                if old != new:
                    self.assertIn("9.8.7-alpha.6", new)

    def test_what_people_install_is_the_release(self):
        self.run_command("prepare", "9.8.7-alpha.6")
        chart = (self.root / "deploy/helm/rustpost/Chart.yaml").read_text()
        self.assertIn('\nversion: 9.8.7-alpha.6\nappVersion: "9.8.7-alpha.6"\n', chart)
        for path in ["deploy/compose.image.yaml", "deploy/.env.example"]:
            text = (self.root / path).read_text()
            self.assertIn("/rustpost-server:9.8.7-alpha.6", text)
            self.assertNotIn(":edge", text)

    def test_check_fails_if_any_one_place_is_left_behind(self):
        self.run_command("prepare", "9.8.7")
        for path, pattern in release.PLACES:
            text = (self.root / path).read_text()
            match = release.find(text, path, pattern)
            stale = text[: match.start(2)] + "9.8.6" + text[match.end(2) :]
            (self.root / path).write_text(stale)
            status, errors = self.run_command("check", "9.8.7")
            self.assertEqual(status, 1, pattern)
            self.assertIn(f"{path} has 9.8.6, not 9.8.7", errors)
            (self.root / path).write_text(text)

    def test_check_fails_on_a_stale_lock_file(self):
        self.run_command("prepare", "9.8.7")
        shutil.copy(release.ROOT / "Cargo.lock", self.root / "Cargo.lock")
        status, errors = self.run_command("check", "9.8.7")
        self.assertEqual(status, 1)
        self.assertIn("Cargo.lock has rustpost ", errors)

    def test_a_version_that_is_not_one_changes_nothing(self):
        before = {path: (self.root / path).read_bytes() for path in FILES}
        status, errors = self.run_command("prepare", "v9.8.7")
        self.assertEqual(status, 1)
        self.assertIn("is not a version", errors)
        self.assertEqual(before, {path: (self.root / path).read_bytes() for path in FILES})

    def test_check_refuses_what_is_not_a_version_even_if_the_files_carry_it(self):
        with mock.patch.object(release, "stage"):
            self.run_command("prepare", "9.8.7-gamma.1")
            self.assertEqual(self.run_command("check", "9.8.7-gamma.1"), (0, ""))
        status, errors = self.run_command("check", "9.8.7-gamma.1")
        self.assertEqual(status, 1)
        self.assertIn("is not a version", errors)

    def test_check_tells_a_prerelease_from_its_release(self):
        for carried, asked in [("9.8.7-rc.1", "9.8.7"), ("9.8.7", "9.8.7-rc.1")]:
            self.run_command("prepare", carried)
            status, errors = self.run_command("check", asked)
            self.assertEqual(status, 1)
            for path in {path for path, _ in release.PLACES} | {"Cargo.lock"}:
                self.assertIn(f"{path} has ", errors)

    def test_check_looks_at_every_package_of_the_workspace(self):
        self.run_command("prepare", "9.8.7")
        path = self.root / "Cargo.lock"
        text = path.read_text()
        old = 'name = "rp-smtp"\nversion = "9.8.7"'
        self.assertIn(old, text)
        path.write_text(text.replace(old, 'name = "rp-smtp"\nversion = "9.8.6"'))
        status, errors = self.run_command("check", "9.8.7")
        self.assertEqual((status, errors), (1, "release: Cargo.lock has rp-smtp 9.8.6, not 9.8.7\n"))

    def test_check_refuses_an_image_that_wins_over_the_version(self):
        self.run_command("prepare", "9.8.7")
        path = self.root / VALUES
        text = path.read_text()
        for key, value in [("tag", "edge"), ("tag", '"edge"'), ("digest", '"sha256:ab"')]:
            path.write_text(text.replace(f'\n  {key}: ""\n', f"\n  {key}: {value}\n"))
            status, errors = self.run_command("check", "9.8.7")
            self.assertEqual(status, 1)
            self.assertIn(f"has the image {key} {value.strip(chr(34))}", errors)

    def test_prepare_fails_if_something_is_left_behind(self):
        with mock.patch.object(Tree, "cargo_update"):
            status, errors = self.run_command("prepare", "9.8.7")
        self.assertEqual(status, 1)
        self.assertIn("Cargo.lock has ", errors)

    def test_a_place_found_twice_is_an_error(self):
        path = self.root / "Cargo.toml"
        path.write_text(path.read_text() + '\nversion = "9.8.7"\n')
        status, errors = self.run_command("check", "9.8.7")
        self.assertEqual(status, 1)
        self.assertIn("matches 2 times", errors)

    def test_the_exit_status_of_the_process(self):
        """The workflow sees nothing else."""
        for version in ["987.0.0", "nonsense"]:
            process = subprocess.run(
                [sys.executable, "-I", "-B", HERE / "release.py", "check", version],
                capture_output=True,
            )
            self.assertEqual(process.returncode, 1, version)

    def test_a_place_that_is_gone_is_an_error(self):
        path = self.root / "deploy/.env.example"
        path.write_text("POSTGRES_PASSWORD=x\n")
        status, errors = self.run_command("check", "9.8.7")
        self.assertEqual(status, 1)
        self.assertIn("matches 0 times", errors)


class Notes(unittest.TestCase):
    def notes(self, version):
        return release.notes(version, "registry.test/rustpost-server", "sha256:ab", "Org")

    def test_command_line(self):
        argv = ["notes", "0.1.0-alpha.1", "--image", "registry.test/rustpost-server"]
        argv += ["--digest", "sha256:ab", "--owner", "Org"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(release.main(argv), 0)
        self.assertEqual(output.getvalue(), self.notes("0.1.0-alpha.1"))

    def test_each_stage_says_what_it_is(self):
        self.assertIn("alpha version", self.notes("0.1.0-alpha.1"))
        self.assertIn("beta version", self.notes("0.1.0-beta.1"))
        self.assertIn("release candidate", self.notes("0.1.0-rc.1"))
        self.assertTrue(self.notes("0.1.0").startswith("## Install"))

    def test_image_and_signature_are_of_this_version(self):
        text = self.notes("0.1.0-alpha.1")
        self.assertIn("`registry.test/rustpost-server:0.1.0-alpha.1`", text)
        self.assertIn("cosign verify registry.test/rustpost-server@sha256:ab ", text)
        self.assertIn(
            "https://github.com/Org/rustpost-server/.github/workflows/publish.yml"
            "@refs/tags/v0.1.0-alpha.1 ",
            text,
        )
        self.assertIn("--certificate-oidc-issuer https://token.actions.githubusercontent.com\n", text)
        self.assertIn("</summary>\n\n```sh\n", text)
        self.assertIn("\n```\n\n</details>\n", text)
        self.assertTrue(text.startswith("> **This is an alpha"))
        self.assertIn("back up the database", text)
        self.assertIn("https://github.com/Org/rustpost-web/releases/tag/v0.1.0-alpha.1", text)


if __name__ == "__main__":
    unittest.main()
