"""Refresh the local Sinete installer catalog from GitHub Releases."""

import argparse
from dataclasses import dataclass
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time


REPOSITORY = "ryro-hq/sinete"
GH_API = ("gh", "api", "--hostname", "github.com", "--method", "GET")
RELEASES_ENDPOINT = f"repos/{REPOSITORY}/releases?per_page=100"
BINARY_MEDIA_TYPE = "Accept: application/octet-stream"
PLATFORMS = {
    "macos-arm64": ("pkg", "dmg", "zip"),
    "macos-x86_64": ("pkg", "dmg", "zip"),
    "windows-x86_64": ("msi", "exe", "zip"),
    "windows-arm64": ("msi", "exe", "zip"),
}
ASSET_TYPES = {
    f"sinete-agent-{platform}.{extension}": (platform, -order)
    for platform, extensions in PLATFORMS.items()
    for order, extension in enumerate(extensions)
}
ASSET_TYPES["sinete-windows-x86_64.msi"] = ("windows-x86_64", 2)
UNSIGNED_WINDOWS_MSI = "sinete-windows-x86_64-unsigned.msi"
PREVIEWS = {
    "sinete-macos-arm64-preview.zip": "macos-arm64",
    "sinete-windows-x86_64-preview.zip": "windows-x86_64",
}
MAX_ASSET_SIZE = 256 * 1024 * 1024
MAX_CATALOG_SIZE = 8 * 1024
BLOCK_SIZE = 256 * 1024
DOWNLOAD_TIMEOUT = 600
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
SHA256 = re.compile(r"sha256:([a-f0-9]{64})")
ASSET_FILE = re.compile(r"[a-f0-9]{64}\.asset")


class SyncError(Exception):
    """A sync failure that can be reported without disclosing API details."""


@dataclass(frozen=True)
class Asset:
    platform: str
    tag: str
    name: str
    sha256: str
    size: int
    prerelease: bool
    asset_id: int

    def catalog_entry(self):
        return {
            "platform": self.platform,
            "tag": self.tag,
            "name": self.name,
            "sha256": self.sha256,
            "size": self.size,
            "prerelease": self.prerelease,
        }


def list_releases():
    try:
        response = subprocess.run(
            (*GH_API, "--paginate", "--slurp", RELEASES_ENDPOINT),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=90,
        )
        pages = json.loads(response.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SyncError("Could not list GitHub releases.") from None
    if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
        raise SyncError("Unexpected GitHub release response.")
    return [release for page in pages for release in page]


def published_release(release):
    if not isinstance(release, dict) or type(release.get("draft")) is not bool:
        raise SyncError("Unexpected GitHub release metadata.")
    if release["draft"]:
        return None
    timestamp = release.get("published_at")
    tag = release.get("tag_name")
    prerelease = release.get("prerelease")
    assets = release.get("assets")
    if (
        not isinstance(tag, str)
        or not isinstance(timestamp, str)
        or type(prerelease) is not bool
        or not isinstance(assets, list)
        or any(not isinstance(asset, dict) for asset in assets)
    ):
        raise SyncError("Unexpected GitHub release metadata.")
    # Strict single-segment tag names can be rendered as a GitHub release URL.
    if TAG.fullmatch(tag) is None:
        return None
    try:
        published_at = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise SyncError("Invalid GitHub release publication date.") from None
    return (prerelease, published_at, tag, assets)


def select_assets(releases):
    """Pick a stable release first, then the latest published date and tag.

    Within a release, prefer the published Windows MSI (signed first) and
    native installers over archives. A development preview ZIP has lowest
    priority. Asset IDs break any remaining ties.
    """
    selected = {}
    for raw_release in releases:
        release = published_release(raw_release)
        if release is None:
            continue
        prerelease, published_at, tag, raw_assets = release
        for raw_asset in raw_assets:
            name = raw_asset.get("name")
            if not isinstance(name, str) or raw_asset.get("state") != "uploaded":
                continue
            asset_type = ASSET_TYPES.get(name)
            # Release assembly allows the unsigned MSI only for v*-* tags.
            if name == UNSIGNED_WINDOWS_MSI:
                if not (prerelease and tag.startswith("v") and "-" in tag):
                    continue
                asset_type = ("windows-x86_64", 1)
            elif prerelease and name in PREVIEWS:
                asset_type = (PREVIEWS[name], -3)
            if asset_type is None:
                continue
            platform, priority = asset_type
            sha256 = raw_asset.get("digest")
            size = raw_asset.get("size")
            asset_id = raw_asset.get("id")
            if (
                not isinstance(sha256, str)
                or SHA256.fullmatch(sha256) is None
                or type(size) is not int
                or not 1 <= size <= MAX_ASSET_SIZE
                or type(asset_id) is not int
                or asset_id < 1
            ):
                continue
            rank = (not prerelease, published_at, tag, priority, asset_id)
            if platform not in selected or rank > selected[platform][0]:
                asset = Asset(
                    platform, tag, name, sha256.removeprefix("sha256:"), size, prerelease, asset_id
                )
                selected[platform] = (rank, asset)
    return [selected[platform][1] for platform in PLATFORMS if platform in selected]


def reuse_cached_asset(path, asset):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as current:
            info = os.fstat(current.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size != asset.size:
                return False
            digest = hashlib.sha256()
            remaining = asset.size
            while remaining:
                data = current.read(min(BLOCK_SIZE, remaining))
                if not data:
                    return False
                remaining -= len(data)
                digest.update(data)
            if current.read(1) or digest.hexdigest() != asset.sha256:
                return False
            if stat.S_IMODE(info.st_mode) != 0o444:
                os.fchmod(current.fileno(), 0o444)
            return True
    except OSError:
        return False


def catalog_asset_files(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as snapshot:
            if not stat.S_ISREG(os.fstat(snapshot.fileno()).st_mode):
                return None
            data = snapshot.read(MAX_CATALOG_SIZE + 1)
    except FileNotFoundError:
        return set()
    except OSError:
        return None
    if len(data) > MAX_CATALOG_SIZE:
        return None
    try:
        catalog = json.loads(data)
        assets = catalog["assets"]
        if (
            catalog["schema"] != 1
            or catalog["repository"] != REPOSITORY
            or not isinstance(assets, list)
            or len(assets) > len(PLATFORMS)
        ):
            return None
        names = {asset["sha256"] + ".asset" for asset in assets}
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return names if all(ASSET_FILE.fullmatch(name) for name in names) else None


def prune_cache(cache, active_files):
    with os.scandir(cache) as files:
        for entry in files:
            if (
                ASSET_FILE.fullmatch(entry.name)
                and entry.name not in active_files
                and entry.is_file(follow_symlinks=False)
            ):
                Path(entry.path).unlink(missing_ok=True)


def download_asset(asset, path):
    endpoint = f"repos/{REPOSITORY}/releases/assets/{asset.asset_id}"
    try:
        with path.open("xb") as output, selectors.DefaultSelector() as selector:
            with subprocess.Popen(
                (*GH_API, "-H", BINARY_MEDIA_TYPE, endpoint),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            ) as api:
                try:
                    verify_download(api, selector, output, asset)
                finally:
                    if api.poll() is None:
                        api.kill()
            output.flush()
            os.fsync(output.fileno())
    except (OSError, subprocess.TimeoutExpired):
        raise SyncError("Could not download and verify a GitHub release asset.") from None


def verify_download(api, selector, output, asset):
    digest = hashlib.sha256()
    remaining = asset.size
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT
    selector.register(api.stdout, selectors.EVENT_READ)
    while True:
        wait = deadline - time.monotonic()
        if wait <= 0 or not selector.select(wait):
            raise SyncError("GitHub asset download timed out.")
        data = api.stdout.read1(min(remaining + 1, BLOCK_SIZE))
        if not data:
            break
        remaining -= len(data)
        if remaining < 0:
            raise SyncError("GitHub asset exceeded its declared size.")
        digest.update(data)
        output.write(data)
    if api.wait(timeout=max(0, deadline - time.monotonic())) != 0:
        raise SyncError("Could not download a GitHub release asset.")
    if remaining or digest.hexdigest() != asset.sha256:
        raise SyncError("GitHub asset size or SHA-256 did not match.")


def sync_releases(cache):
    cache.mkdir(mode=0o755, parents=True, exist_ok=True)
    cache.chmod(0o755)
    with (cache / ".sync.lock").open("a") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SyncError("Another release sync is running.") from None
        assets = select_assets(list_releases())
        active_files = {f"{asset.sha256}.asset" for asset in assets}
        catalog_path = cache / "catalog.json"
        previous_files = catalog_asset_files(catalog_path)
        with tempfile.TemporaryDirectory(prefix=".stage-", dir=cache) as directory:
            staging = Path(directory)
            for asset in assets:
                name = f"{asset.sha256}.asset"
                if reuse_cached_asset(cache / name, asset):
                    continue
                if reuse_cached_asset(staging / name, asset):
                    continue
                download_asset(asset, staging / name)
                (staging / name).chmod(0o444)

            snapshot = staging / "catalog.json"
            catalog = {
                "schema": 1,
                "repository": REPOSITORY,
                "assets": [asset.catalog_entry() for asset in assets],
            }
            with snapshot.open("x", encoding="utf-8") as output:
                json.dump(catalog, output, separators=(",", ":"))
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            snapshot.chmod(0o444)
            for path in staging.glob("*.asset"):
                path.replace(cache / path.name)
            snapshot.replace(catalog_path)
        # An open file remains readable even when its old cache entry is removed.
        # Keep the previous snapshot's assets for readers still opening a file.
        if previous_files is not None:
            try:
                prune_cache(cache, active_files | previous_files)
            except OSError:
                print("Release catalog synced. Cache cleanup failed.", file=sys.stderr)
    return len(assets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache_dir", type=Path)
    args = parser.parse_args()
    try:
        count = sync_releases(args.cache_dir)
    except SyncError as error:
        print(error, file=sys.stderr)
        return 1
    except OSError:
        print("Could not update the local release cache.", file=sys.stderr)
        return 1
    print(f"Synced {count} desktop release asset(s) from {REPOSITORY}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
