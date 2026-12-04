"""Exercise the deployed gateway entrypoint, route fencing and TLS dispatch."""

import http.client
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from uuid import uuid4


DIRECTORY = Path(__file__).resolve().parent
HOST = "gateway.test"
FIXTURE_IMAGE = "node:24-alpine@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c"
EDGE_ALPN = "sinete-edge/1"
PAYLOAD = bytes(range(256)) * 2


def openssl(directory, *arguments):
    subprocess.run(
        ["openssl", *arguments], cwd=directory, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=True, timeout=20,
    )


def compose_project(scratch):
    name = f"sinete-gateway-{uuid4().hex}"
    env = dict(os.environ, SINETE_CUSTODY_STATE=scratch,
               SINETE_GATEWAY_CONFIG_DIR=str(DIRECTORY),
               SINETE_CUSTODY_HOST=HOST,
               SINETE_CUSTODY_KEK_ID="00000000-0000-4000-8000-000000000001",
               SINETE_CUSTODY_IMAGE="sinete:unused")
    return name, ["docker", "compose", "-p", name, "-f", str(DIRECTORY / "compose.yaml")], env


def check_startup():
    with tempfile.TemporaryDirectory(prefix="sinete-gateway-") as scratch:
        tls = Path(scratch, "gateway")
        tls.mkdir(mode=0o755)
        # Throwaway certificates suffice for the syntax and filesystem checks.
        openssl(tls, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", f"/CN={HOST}", "-out", "public.crt",
                "-keyout", "public.key")
        for name in ("vault-ca.crt", "console-ca.crt", "vault-client.crt"):
            shutil.copyfile(tls / "public.crt", tls / name)
        shutil.copyfile(tls / "public.key", tls / "vault-client.key")
        # Only the gateway subdirectory is mounted; its parent is private.
        for fixture in tls.iterdir():
            fixture.chmod(0o444)
        _, compose, env = compose_project(scratch)
        try:
            subprocess.run(compose + ["run", "--rm", "--no-deps", "gateway",
                                      "nginx", "-t"], env=env, check=True, timeout=120)
        finally:
            subprocess.run(compose + ["down"], env=env, check=True, timeout=30)


def generate_test_pki(scratch):
    gateway = Path(scratch, "gateway")
    fixtures = Path(scratch, "fixtures")
    gateway.mkdir(mode=0o755)
    fixtures.mkdir(mode=0o755)
    openssl(fixtures, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-subj", "/CN=Sinete routing test CA", "-keyout", "issuer.key", "-out", "issuer.crt")
    certificates = [
        ("browser", f"DNS:{HOST}", "serverAuth"),
        ("edge", f"DNS:{HOST}", "serverAuth"),
        ("console", "DNS:console", "serverAuth"),
        ("device", "URI:urn:sinete:device:test-pc", "clientAuth"),
    ]
    for serial, (name, san, purpose) in enumerate(certificates, 2):
        (fixtures / "extensions").write_text(
            f"subjectAltName={san}\nextendedKeyUsage={purpose}\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
            encoding="ascii",
        )
        openssl(fixtures, "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
        openssl(fixtures, "x509", "-req", "-in", f"{name}.csr", "-days", "1",
                "-CA", "issuer.crt", "-CAkey", "issuer.key", "-set_serial", str(serial),
                "-extfile", "extensions", "-out", f"{name}.crt")
        (fixtures / f"{name}.csr").unlink()
    (fixtures / "issuer.key").unlink()
    (fixtures / "extensions").unlink()
    for source, target in [
        ("browser.crt", "public.crt"), ("browser.key", "public.key"),
        ("issuer.crt", "console-ca.crt"), ("issuer.crt", "vault-ca.crt"),
        ("device.crt", "vault-client.crt"), ("device.key", "vault-client.key"),
    ]:
        destination = gateway / target
        shutil.copyfile(fixtures / source, destination)
        destination.chmod(0o444)
    shutil.copyfile(DIRECTORY / "tls-fixture.js", fixtures / "tls-fixture.js")
    return fixtures


def tls_context(fixtures, protocols, device=False):
    context = ssl.create_default_context(cafile=str(fixtures / "issuer.crt"))
    context.set_alpn_protocols(protocols)
    if device:
        context.load_cert_chain(fixtures / "device.crt", fixtures / "device.key")
    return context


def http_request(port, context, method, path, content_type="application/json"):
    headers = [f"{method} {path} HTTP/1.1", f"Host: {HOST}", "Connection: close"]
    body = b""
    if method == "POST":
        body = b"action=review" if content_type == "application/x-www-form-urlencoded" else b"{}"
        headers += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}"]
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        with context.wrap_socket(connection, server_hostname=HOST) as encrypted:
            encrypted.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
            response = http.client.HTTPResponse(encrypted, method=method)
            response.begin()
            return response.status, response.read()


def wait_for_console(port, context):
    deadline = time.monotonic() + 30
    last_result = "connection unavailable"
    while time.monotonic() < deadline:
        try:
            status, body = http_request(port, context, "GET", "/login")
            if status == 200:
                assert body == b"console fixture GET /login"
                return
            last_result = f"HTTP {status}"
        except (OSError, http.client.HTTPException) as error:
            last_result = type(error).__name__
        time.sleep(0.2)
    raise AssertionError(f"the gateway could not serve the TLS Console fixture: {last_result}")


def verify_http_routes(port, context):
    proposal = str(uuid4())
    allowed = [
        ("GET", "/devices"), ("HEAD", "/devices"), ("POST", "/devices"),
        ("GET", "/approvals"), ("POST", f"/approvals/{proposal}/approve"),
        ("POST", f"/approvals/{proposal}/apply"), ("GET", "/account"),
        ("POST", "/account/passkeys/start"), ("POST", "/account/passkeys"),
        ("GET", "/assets/custody-passkeys.js"),
        ("POST", "/agent/pair/start"), ("POST", "/agent/pair/token"),
    ]
    for method, path in allowed:
        content_type = "application/x-www-form-urlencoded" if path == "/devices" else "application/json"
        status, body = http_request(port, context, method, path, content_type)
        assert status == 200, (method, path, status)
        if method != "HEAD":
            assert body == f"console fixture {method} {path}".encode("ascii")
    denied = [
        ("POST", "/devices/"), ("GET", "/devices/other"), ("POST", "/devices?x=1"),
        ("POST", "/approvals/1-2-3/approve"), ("POST", f"/approvals/{proposal}/approve?x=1"),
        ("GET", f"/approvals/{proposal}/apply"), ("POST", f"/approvals/{proposal}/Approve"),
        ("POST", f"/approvals/{proposal}%2Fapprove"), ("POST", "/agent/pair/unknown"),
        ("GET", "/agent/pair/token"), ("GET", "/readyz"),
    ]
    for method, path in denied:
        status, _ = http_request(port, context, method, path)
        assert status == 404, (method, path, status)


def exchange_edge(port, context, hostname, edge_certificate=None):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        with context.wrap_socket(connection, server_hostname=hostname) as encrypted:
            if edge_certificate is not None:
                assert encrypted.selected_alpn_protocol() == EDGE_ALPN
                assert encrypted.getpeercert(binary_form=True) == edge_certificate
            encrypted.sendall(PAYLOAD[:127])
            encrypted.sendall(PAYLOAD[127:])
            with encrypted.makefile("rb") as stream:
                return stream.read(len(PAYLOAD) + len(b"edge fixture "))


def expect_blocked(port, context, hostname):
    try:
        received = exchange_edge(port, context, hostname)
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
        return
    assert received == b"", "a rejected TLS connection delivered application bytes"


def verify_edge(port, fixtures):
    device = tls_context(fixtures, [EDGE_ALPN], device=True)
    edge_certificate = ssl.PEM_cert_to_DER_cert(
        (fixtures / "edge.crt").read_text(encoding="ascii")
    )
    assert exchange_edge(port, device, HOST, edge_certificate) == b"edge fixture " + PAYLOAD

    expect_blocked(port, tls_context(fixtures, [EDGE_ALPN]), HOST)
    # Without client-side hostname checking, a routing mistake would reach the
    # fixture with valid device credentials and return its echo.
    device.check_hostname = False
    expect_blocked(port, device, "another.test")


def check_routing():
    with tempfile.TemporaryDirectory(prefix="sinete-routing-") as scratch:
        fixtures = generate_test_pki(scratch)
        project, compose, env = compose_project(scratch)
        gateway = project + "-gateway"
        fixture = project + "-fixture"
        try:
            subprocess.run(
                compose + ["run", "--rm", "--no-deps", "--detach", "--name", gateway,
                           "--publish", "127.0.0.1::8443", "-e", "EDGE_UPSTREAM=edge:7404",
                           "gateway"],
                env=env, stdout=subprocess.DEVNULL, check=True, timeout=120,
            )
            subprocess.run(
                ["docker", "run", "--rm", "--detach", "--name", fixture,
                 "--network", project + "_custody", "--network-alias", "console",
                 "--network-alias", "edge", "--volume", f"{fixtures}:/fixtures:ro",
                 FIXTURE_IMAGE, "node", "/fixtures/tls-fixture.js"],
                stdout=subprocess.DEVNULL, check=True, timeout=120,
            )
            address = subprocess.check_output(
                ["docker", "port", gateway, "8443/tcp"], text=True, timeout=10,
            ).strip()
            host, port_text = address.rsplit(":", 1)
            assert host == "127.0.0.1"
            port = int(port_text)

            browser = tls_context(fixtures, ["http/1.1"])
            wait_for_console(port, browser)
            verify_http_routes(port, browser)
            similar_alpn = tls_context(fixtures, ["sinete-edge/10", "http/1.1"])
            assert http_request(port, similar_alpn, "GET", "/login") == (
                200, b"console fixture GET /login",
            )
            verify_edge(port, fixtures)
            print("Gateway HTTPS, exact HTTP routes, ALPN passthrough and device mTLS passed.")
        finally:
            subprocess.run(["docker", "rm", "--force", fixture, gateway], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            subprocess.run(compose + ["down"], env=env, check=True, timeout=30)


if __name__ == "__main__":
    check_startup()
    check_routing()
