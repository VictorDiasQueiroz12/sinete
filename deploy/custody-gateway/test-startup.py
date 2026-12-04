"""Exercise the gateway's real entrypoint, TLS config and read-only filesystem."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from uuid import uuid4


def check_startup():
    directory = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="sinete-gateway-") as scratch:
        tls = Path(scratch, "gateway")
        tls.mkdir(mode=0o755)
        # Throwaway certificates suffice for the syntax and filesystem checks.
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-subj", "/CN=gateway.test", "-out", "public.crt",
             "-keyout", "public.key"],
            cwd=tls, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
        )
        for name in ("vault-ca.crt", "console-ca.crt", "vault-client.crt"):
            shutil.copyfile(tls / "public.crt", tls / name)
        shutil.copyfile(tls / "public.key", tls / "vault-client.key")
        # Only the gateway subdirectory is mounted; its parent is private.
        for fixture in tls.iterdir():
            fixture.chmod(0o444)
        env = dict(os.environ, SINETE_CUSTODY_STATE=scratch,
                   SINETE_GATEWAY_CONFIG_DIR=str(directory),
                   SINETE_CUSTODY_HOST="gateway.test",
                   SINETE_CUSTODY_KEK_ID="00000000-0000-4000-8000-000000000001",
                   SINETE_CUSTODY_IMAGE="sinete:unused")
        compose = ["docker", "compose", "-p", f"sinete-gateway-{uuid4().hex}",
                   "-f", str(directory / "compose.yaml")]
        try:
            subprocess.run(compose + ["run", "--rm", "--no-deps", "gateway",
                                      "nginx", "-t"], env=env, check=True)
        finally:
            subprocess.run(compose + ["down"], env=env, check=True)


if __name__ == "__main__":
    check_startup()
