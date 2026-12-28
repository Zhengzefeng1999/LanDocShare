"""Run with python -B -m unittest discover -s packaging -p test_publish_skill.py."""
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import publish_skill as release


class PlatformReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.config = {"registry": "https://example.invalid", "hub_cert_sha256": "a"*64, "pin_scope": "hub"}
        self.files = {k: (release.SOURCE / k).read_bytes() for k in release.FILES[:2]}
        self.files[release.FILES[2]] = json.dumps(self.config).encode()

    def archive(self, files):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            for k, v in files.items():
                z.writestr(release.NAME + "/" + k, v)
        return data.getvalue()

    def test_version_mapping(self):
        self.assertEqual(release.platform_version("3.5"), "3.5.0")
        self.assertEqual(release.platform_version("3.5.1"), "3.5.1")
        with self.assertRaises(SystemExit):
            release.platform_version("3.5-rc")

    def test_only_exact_public_package(self):
        self.assertEqual(release.verified_files(self.archive(self.files), self.config), self.files)
        for change in ({"extra": b"other"}, {"scripts/query.py": b"changed"},
                       {"scripts/config.json": json.dumps(dict(self.config, personal=True)).encode()}):
            with self.assertRaises(SystemExit):
                release.verified_files(self.archive({**self.files, **change}), self.config)

    def sync(self, current, publish=True, after="3.5.0"):
        cli = Mock(__file__="skill_cli.py")
        cli.parse_semver.side_effect = lambda v: tuple(map(int, v.split(".")))
        cli.api_get.side_effect = [{"versions": [{"version": current}]},
                                   {"version": current}, {"version": after}]
        release.ensure_release(cli, "https://example.invalid", "3.5.0",
                               self.files, self.work, publish, "test")

    @patch.object(release, "run")
    def test_verify_only_same_version_and_newer_never_upload(self, run):
        self.sync("3.5.0")
        with self.assertRaises(SystemExit):
            self.sync("3.4.0", publish=False)
        with self.assertRaises(SystemExit):
            self.sync("3.6.0")
        run.assert_not_called()

    @patch.dict(os.environ, SKILL_UPLOADER="fixture", SKILL_PASSWORD="fixture")
    @patch.object(release, "run")
    def test_upload_once_and_require_latest(self, run):
        with self.assertRaises(SystemExit):
            self.sync("3.4.0", after="3.4.0")
        run.assert_called_once()
        self.assertNotIn("fixture", run.call_args.args[0])
        self.assertEqual({x.relative_to(self.work / release.NAME).as_posix()
                          for x in (self.work / release.NAME).rglob("*") if x.is_file()}, set(self.files))

    @patch.object(release, "run")
    def test_modified_install_not_executed(self, run):
        def install(*args):
            dest = self.work / "skills" / release.NAME
            for k, b in self.files.items():
                f = dest / k
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(b)
            (dest / ".skill-meta.json").write_text('{"version":"3.5.0"}')
            (dest / "scripts/query.py").write_bytes(b"changed")
        run.side_effect = install
        with self.assertRaises(SystemExit):
            release.verify_install(Mock(__file__="skill_cli.py"), "https://example.invalid",
                                   "3.5.0", self.files, self.work)
        run.assert_called_once()
