import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SELECT_ASSETS = Path(__file__).resolve().with_name("select-release-assets.sh")
SIGNED_MSI = "sinete-windows-x86_64.msi"
UNSIGNED_MSI = "sinete-windows-x86_64-unsigned.msi"


class ReleaseAssets(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.output = self.root / "outputs"
        unsigned = self.root / "unsigned-msi"
        unsigned.mkdir()
        (unsigned / SIGNED_MSI).write_bytes(b"unsigned fixture")

    def select(self, tag, configured, *, signed=False):
        archives = [
            f"sinete-{tag}-x86_64-unknown-linux-gnu.tar.gz",
            f"sinete-{tag}-x86_64-unknown-linux-musl.tar.gz",
        ]
        if "-" in tag:
            archives += ["sinete-macos-arm64-preview.zip", "sinete-windows-x86_64-preview.zip"]
        for asset in archives:
            (self.dist / asset).write_text(asset, encoding="utf-8")
        if signed:
            (self.dist / SIGNED_MSI).write_bytes(b"signed fixture")

        result = subprocess.run(
            ["bash", str(SELECT_ASSETS), tag, configured],
            cwd=self.root,
            env={**os.environ, "GITHUB_OUTPUT": str(self.output)},
            capture_output=True,
            text=True,
        )
        return result, archives

    def assert_release_assets(self, archives, msi, payload):
        assets = {*archives, msi}
        self.assertEqual({path.name for path in self.dist.iterdir()}, assets | {"SHA256SUMS"})
        self.assertEqual((self.dist / msi).read_bytes(), payload)
        # SHA256SUMS is also the subject list for the build-provenance action.
        checksums = (self.dist / "SHA256SUMS").read_text().splitlines()
        self.assertCountEqual(
            checksums,
            [f"{hashlib.sha256((self.dist / asset).read_bytes()).hexdigest()}  {asset}" for asset in assets],
        )

    def test_unconfigured_prerelease_has_unsigned_msi_and_warning(self):
        result, archives = self.select("v0.1.0-alpha.9", "false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_release_assets(archives, UNSIGNED_MSI, b"unsigned fixture")
        warning = self.output.read_text()
        self.assertIn("is unsigned. Windows SmartScreen will warn.", warning)
        self.assertIn("verify its SHA-256 against `SHA256SUMS`", warning)
        self.assertIn(f"gh attestation verify {UNSIGNED_MSI} --repo ryro-hq/sinete", warning)

    def test_unconfigured_prerelease_rejects_both_msi_variants(self):
        result, _ = self.select("v0.1.0-alpha.9", "false", signed=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected release asset count", result.stdout)
        self.assertFalse((self.dist / "SHA256SUMS").exists())
        self.assertFalse(self.output.exists())

    def test_unconfigured_stable_requires_signed_msi(self):
        result, _ = self.select("v0.1.0", "false")
        self.assert_signed_msi_required(result)

    def test_configured_stable_keeps_signed_msi_without_previews(self):
        result, archives = self.select("v0.1.0", "true", signed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_release_assets(archives, SIGNED_MSI, b"signed fixture")
        self.assertEqual(self.output.read_text(), "release_warning=\n")

    def test_configured_prerelease_keeps_signed_msi(self):
        result, archives = self.select("v0.1.0-alpha.9", "true", signed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_release_assets(archives, SIGNED_MSI, b"signed fixture")
        self.assertEqual(self.output.read_text(), "release_warning=\n")

    def test_configured_prerelease_without_signed_msi_fails(self):
        result, _ = self.select("v0.1.0-alpha.9", "true")
        self.assert_signed_msi_required(result)

    def test_prerelease_without_a_signing_decision_requires_signed_msi(self):
        result, _ = self.select("v0.1.0-alpha.9", "")
        self.assert_signed_msi_required(result)

    def assert_signed_msi_required(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The required signed Windows MSI is missing", result.stdout)
        self.assertFalse((self.dist / UNSIGNED_MSI).exists())
        self.assertFalse((self.dist / "SHA256SUMS").exists())
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
