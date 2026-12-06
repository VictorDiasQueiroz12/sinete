"""The lab's gateway names the same origin as the files that carry public_origin."""

from pathlib import Path
import re
import tomllib
import unittest
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent


def host_and_authority(origin):
    """What the gateway's PUBLIC_HOST and PUBLIC_AUTHORITY must be for `origin`."""
    parts = urlsplit(origin)
    assert parts.scheme == "https" and parts.path == "" and not parts.query and not parts.fragment, origin
    return parts.hostname, parts.netloc


def one(pattern, text):
    found = re.findall(pattern, text, re.MULTILINE)
    assert len(found) == 1, (pattern, found)
    return found[0]


class GatewayOriginTest(unittest.TestCase):
    def test_the_derivation_keeps_a_port_in_the_authority_only(self):
        self.assertEqual(host_and_authority("https://a.example.test"), ("a.example.test", "a.example.test"))
        self.assertEqual(
            host_and_authority("https://a.example.test:8443"), ("a.example.test", "a.example.test:8443")
        )

    def test_the_gateway_agrees_with_public_origin_in_the_console_and_the_vault_files(self):
        console = tomllib.loads((HERE / "console.toml").read_text())["public_origin"]
        vault = one(r'^public_origin = "([^"]+)"$', (HERE / "lab.sh").read_text())
        self.assertEqual(console, vault)
        host, authority = host_and_authority(console)
        compose = (HERE / "compose.yaml").read_text()
        self.assertEqual(one(r"^\s+PUBLIC_HOST: (\S+)$", compose), host)
        self.assertEqual(one(r"^\s+PUBLIC_AUTHORITY: (\S+)$", compose), authority)
        # The lab's origin has a port, so the two values differ.
        self.assertNotEqual(host, authority)


if __name__ == "__main__":
    unittest.main()
