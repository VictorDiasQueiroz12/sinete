"""Tests for the GitHub release catalog and local asset cache."""

from contextlib import redirect_stderr
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from release_sync import MAX_ASSET_SIZE, REPOSITORY, SyncError, select_assets, sync_releases


WINDOWS_MSI = "sinete-windows-x86_64.msi"
UNSIGNED_WINDOWS_MSI = "sinete-windows-x86_64-unsigned.msi"
WINDOWS_PREVIEW = "sinete-windows-x86_64-preview.zip"


def installer(asset_id, name, payload=b"desktop-client"):
    return {
        "id": asset_id,
        "name": name,
        "size": len(payload),
        "state": "uploaded",
        "digest": f"sha256:{hashlib.sha256(payload).hexdigest()}",
    }


def release(tag, day, assets, *, prerelease=False, draft=False):
    return {
        "tag_name": tag,
        "published_at": None if draft else f"2026-12-{day:02}T18:30:00Z",
        "prerelease": prerelease,
        "draft": draft,
        "assets": assets,
    }


class SelectionTests(unittest.TestCase):
    def test_latest_stable_per_platform_and_native_installer_preferred(self):
        published = [
            release("v1.0.0", 1, [
                installer(1, "sinete-agent-macos-arm64.zip"),
                installer(2, "sinete-agent-macos-arm64.pkg"),
            ]),
            release("v2.0.0-rc.1", 2, [
                installer(3, "sinete-macos-arm64-preview.zip"),
                installer(4, "sinete-agent-windows-arm64.msi"),
            ], prerelease=True),
            release("v2.0.0", 3, [
                installer(5, "sinete-agent-windows-arm64.msi"),
            ], draft=True),
            release("v1.0.1", 4, [
                installer(6, "sinete-agent-windows-x86_64.exe"),
            ]),
            release("v1.0.2", 5, [
                installer(7, "sinete-agent-windows-x86_64.msi"),
            ]),
        ]
        for ordered in [published, list(reversed(published))]:
            selection = select_assets(ordered)
            self.assertEqual([asset.asset_id for asset in selection], [2, 7, 4])

    def test_windows_preview_requires_a_published_prerelease(self):
        asset = installer(8, WINDOWS_PREVIEW)
        self.assertEqual(select_assets([release("v1.1.0", 1, [asset])]), [])
        selected = select_assets([release("v1.2.0-rc.1", 2, [asset], prerelease=True)])
        self.assertEqual([entry.asset_id for entry in selected], [8])
        self.assertTrue(selected[0].prerelease)

    def test_signed_windows_msi_is_picked_for_a_stable_release_and_wins_a_prerelease_tie(self):
        signed = installer(1, WINDOWS_MSI)
        unsigned = installer(2, UNSIGNED_WINDOWS_MSI)
        preview = installer(3, WINDOWS_PREVIEW)
        for published in [
            release("v1.1.0", 1, [signed]),
            release("v1.2.0-rc.1", 2, [preview, unsigned, signed], prerelease=True),
        ]:
            with self.subTest(tag=published["tag_name"]):
                self.assertEqual([asset.name for asset in select_assets([published])], [WINDOWS_MSI])

    def test_unsigned_windows_msi_beats_the_preview_from_the_same_prerelease(self):
        unsigned = installer(1, UNSIGNED_WINDOWS_MSI)
        preview = installer(2, WINDOWS_PREVIEW)
        published = release("v0.1.0-alpha.9", 1, [unsigned, preview], prerelease=True)
        selected, = select_assets([published])
        self.assertEqual(selected.name, UNSIGNED_WINDOWS_MSI)
        self.assertEqual(selected.platform, "windows-x86_64")
        self.assertTrue(selected.prerelease)
        self.assertEqual(selected.sha256, unsigned["digest"].removeprefix("sha256:"))

    def test_unsigned_windows_msi_requires_a_published_prerelease_with_a_prerelease_tag(self):
        asset = installer(1, UNSIGNED_WINDOWS_MSI)
        for published in [
            release("v1.1.0", 1, [asset]),
            release("v1.1.0-rc.1", 1, [asset]),
            release("v1.1.0", 1, [asset], prerelease=True),
            release("1.1.0-rc.1", 1, [asset], prerelease=True),
            release("v1.1.0-rc.1", 1, [asset], prerelease=True, draft=True),
        ]:
            with self.subTest(release=published):
                self.assertEqual(select_assets([published]), [])

    def test_ignores_unpublished_unsafe_unsupported_and_unverified_assets(self):
        name = "sinete-agent-macos-arm64.pkg"
        payloads = [
            installer(1, "sinete-v1.2.0-x86_64-unknown-linux-gnu.tar.gz"),
            installer(2, "sinete-macos-arm64-preview.zip"),
            installer(3, "sinete-agent-windows-arm64.pkg"),
            dict(installer(4, name), digest=None),
            dict(installer(5, name), digest="a" * 64),
            dict(installer(6, name), size=MAX_ASSET_SIZE + 1),
            dict(installer(7, name), state="new"),
            dict(installer(8, name), size=True),
            dict(installer(9, name), id=True),
            installer(10, "../sinete-agent-macos-arm64.pkg"),
        ]
        self.assertEqual(select_assets([
            release("v1.2.0", 1, payloads),
            release("other/tag", 2, [installer(11, name)]),
            release("v1.3.0", 3, [installer(12, name)], draft=True),
            release("v[12]", 4, [installer(14, name)]),
        ]), [])
        preview = release("v1.4.0-beta", 4, [installer(13, "sinete-macos-arm64-preview.zip")],
                          prerelease=True)
        self.assertTrue(select_assets([preview])[0].prerelease)


class SyncTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)
        self.cache = self.root / "releases"
        self.catalog = self.cache / "catalog.json"
        mock = self.root / "mock"
        mock.mkdir()
        self.mock = mock
        cli = self.root / "gh"
        cli.write_text(f"""#!{sys.executable}
import os
from pathlib import Path
import re
import sys

mock = Path(os.environ["SINETE_MOCK_GH"])
with (mock / "requests").open("a") as requests:
    requests.write(sys.argv[-1] + "\\n")
assert sys.argv[1:6] == ["api", "--hostname", "github.com", "--method", "GET"]
if sys.argv[6:] == ["--paginate", "--slurp", "repos/{REPOSITORY}/releases?per_page=100"]:
    sys.stdout.buffer.write((mock / "pages.json").read_bytes())
else:
    assert sys.argv[6:8] == ["-H", "Accept: application/octet-stream"]
    match = re.fullmatch(r"repos/{REPOSITORY}/releases/assets/([1-9][0-9]*)", sys.argv[8])
    assert match is not None and len(sys.argv) == 9
    sys.stdout.buffer.write((mock / match.group(1)).read_bytes())
""", encoding="utf-8")
        cli.chmod(0o700)
        environ = patch.dict(os.environ, {"PATH": str(self.root), "SINETE_MOCK_GH": str(mock)})
        environ.start()
        self.addCleanup(environ.stop)

    def pages(self, *pages):
        (self.mock / "pages.json").write_text(json.dumps(pages), encoding="utf-8")

    def test_publish_atomically_cache_verified_assets_and_accept_empty_release_list(self):
        payload = b"verified macOS installer"
        asset = installer(1, "sinete-agent-macos-arm64.pkg", payload)
        (self.mock / "1").write_bytes(payload)
        self.pages([release("v1.0.0", 1, [])], [release("v1.1.0", 2, [asset])])
        self.assertEqual(sync_releases(self.cache), 1)
        sha256 = asset["digest"].removeprefix("sha256:")
        downloaded = self.cache / f"{sha256}.asset"
        self.assertEqual(downloaded.read_bytes(), payload)
        self.assertEqual(json.loads(self.catalog.read_bytes()), {
            "schema": 1,
            "repository": REPOSITORY,
            "assets": [{
                "platform": "macos-arm64",
                "tag": "v1.1.0",
                "name": asset["name"],
                "sha256": sha256,
                "size": len(payload),
                "prerelease": False,
            }],
        })
        for path, mode in [(self.cache, 0o755), (downloaded, 0o444), (self.catalog, 0o444)]:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)

        (self.mock / "1").unlink()
        downloaded.chmod(0o600)
        self.assertEqual(sync_releases(self.cache), 1)
        self.assertEqual(stat.S_IMODE(downloaded.stat().st_mode), 0o444)
        self.assertEqual((self.mock / "requests").read_text().count("assets/1"), 1)
        (self.mock / "1").write_bytes(payload)
        downloaded.chmod(0o644)
        downloaded.write_bytes(b"-" * len(payload))
        self.assertEqual(sync_releases(self.cache), 1)
        self.assertEqual(downloaded.read_bytes(), payload)
        self.assertEqual((self.mock / "requests").read_text().count("assets/1"), 2)

        self.pages([])
        self.assertEqual(sync_releases(self.cache), 0)
        self.assertEqual(json.loads(self.catalog.read_bytes())["assets"], [])
        self.assertTrue(downloaded.exists())

    def test_partial_sync_and_api_failure_keep_previous_catalog(self):
        self.pages([])
        sync_releases(self.cache)
        previous = self.catalog.read_bytes()
        first = installer(1, "sinete-agent-macos-arm64.pkg", b"valid")
        second = installer(2, UNSIGNED_WINDOWS_MSI, b"tests")
        preview = installer(3, WINDOWS_PREVIEW, b"preview")
        (self.mock / "1").write_bytes(b"valid")
        (self.mock / "3").write_bytes(b"preview")
        self.pages([release("v1.0.0-rc.1", 1, [first, second, preview], prerelease=True)])
        for payload in [b"tiny", b"wrong", b"longer"]:
            with self.subTest(payload=payload):
                (self.mock / "2").write_bytes(payload)
                with self.assertRaises(SyncError):
                    sync_releases(self.cache)
                self.assertEqual(self.catalog.read_bytes(), previous)
                self.assertEqual(list(self.cache.glob("*.asset")), [])
        (self.mock / "2").unlink()
        with self.assertRaises(SyncError):
            sync_releases(self.cache)
        (self.mock / "pages.json").write_bytes(b'{"error":"unexpected"}')
        with self.assertRaises(SyncError):
            sync_releases(self.cache)
        self.assertEqual(self.catalog.read_bytes(), previous)

    def test_pruning_keeps_current_previous_and_open_files(self):
        name = "sinete-agent-macos-arm64.pkg"
        snapshots = []
        for asset_id in range(1, 4):
            payload = f"installer-v{asset_id}".encode()
            entry = installer(asset_id, name, payload)
            path = self.cache / (entry["digest"].removeprefix("sha256:") + ".asset")
            (self.mock / str(asset_id)).write_bytes(payload)
            snapshots.append((release(f"v{asset_id}", asset_id, [entry]), path, payload))
        first, second, third = snapshots
        self.pages([first[0]])
        sync_releases(self.cache)

        unrelated = self.cache / "keep.asset"
        unrelated.write_bytes(b"keep")
        directory = self.cache / ("a" * 64 + ".asset")
        directory.mkdir()
        link = self.cache / ("b" * 64 + ".asset")
        link.symlink_to(unrelated)
        uppercase = self.cache / ("C" * 64 + ".asset")
        uppercase.touch()
        with first[1].open("rb") as in_flight:
            self.pages([second[0]])
            sync_releases(self.cache)
            self.assertTrue(first[1].exists())
            self.pages([third[0]])
            sync_releases(self.cache)
            self.assertFalse(first[1].exists())
            self.assertEqual(in_flight.read(), first[2])
        self.assertTrue(second[1].is_file())
        self.assertTrue(third[1].is_file())
        self.assertEqual(unrelated.read_bytes(), b"keep")
        self.assertTrue(directory.is_dir())
        self.assertTrue(link.is_symlink())
        self.assertTrue(uppercase.is_file())

    def test_cleanup_failure_keeps_successful_sync(self):
        payload = b"installer"
        asset = installer(1, "sinete-agent-macos-arm64.pkg", payload)
        (self.mock / "1").write_bytes(payload)
        self.pages([release("v1.0.0", 1, [asset])])
        stderr = io.StringIO()
        failure = patch("release_sync.prune_cache", side_effect=PermissionError)
        with failure, redirect_stderr(stderr):
            self.assertEqual(sync_releases(self.cache), 1)
        self.assertIn("Cache cleanup failed", stderr.getvalue())
        assets = json.loads(self.catalog.read_bytes())["assets"]
        self.assertEqual(assets[0]["name"], asset["name"])

    def test_symlink_asset_is_replaced_without_changing_its_target(self):
        payload = b"installer"
        asset = installer(1, "sinete-agent-macos-arm64.pkg", payload)
        target = self.root / "untouched"
        target.write_bytes(payload)
        target.chmod(0o600)
        self.cache.mkdir()
        cached = self.cache / (asset["digest"].removeprefix("sha256:") + ".asset")
        cached.symlink_to(target)
        (self.mock / "1").write_bytes(payload)
        self.pages([release("v1.0.0", 1, [asset])])
        self.assertEqual(sync_releases(self.cache), 1)
        self.assertFalse(cached.is_symlink())
        self.assertEqual(cached.read_bytes(), payload)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_parallel_sync_fails_without_touching_current_snapshot(self):
        self.pages([])
        sync_releases(self.cache)
        previous = self.catalog.read_bytes()
        with (self.cache / ".sync.lock").open() as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            with self.assertRaisesRegex(SyncError, "Another release sync is running"):
                sync_releases(self.cache)
        self.assertEqual(self.catalog.read_bytes(), previous)


if __name__ == "__main__":
    unittest.main()
