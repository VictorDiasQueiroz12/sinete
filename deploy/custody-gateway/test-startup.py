"""Exercise the deployed gateway entrypoint, route fencing and TLS dispatch."""

import http.client
import json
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
EDGE_ALPN = "sinete-edge"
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
        ("vault", "DNS:vault", "serverAuth"),
        ("gateway-client", "DNS:sinete-custody-gateway", "clientAuth"),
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
        ("gateway-client.crt", "vault-client.crt"), ("gateway-client.key", "vault-client.key"),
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
    passkey = "A" * 22
    allowed = [
        ("GET", "/devices"), ("HEAD", "/devices"),
        ("GET", "/approvals"), ("POST", f"/approvals/{proposal}/approve"),
        ("POST", f"/approvals/{proposal}/apply"), ("GET", "/account"),
        ("POST", f"/account/passkey-proposals/{passkey}"),
        ("GET", "/assets/custody-passkeys.js"),
        # The notices the Vault's 303 after a device form names.
        ("GET", "/devices?notice=approved"), ("GET", "/devices?notice=revoked"), ("GET", "/devices?notice=revoked_own"),
        ("GET", "/devices?notice=released"),
        ("GET", "/devices?notice=invalid"),
    ]
    for method, path in allowed:
        content_type = "application/x-www-form-urlencoded" if path == "/devices" else "application/json"
        status, body = http_request(port, context, method, path, content_type)
        assert status == 200, (method, path, status)
        if method != "HEAD":
            assert body == f"console fixture {method} {path}".encode("ascii")
    denied = [
        ("POST", "/devices/"), ("GET", "/devices/other"), ("POST", "/devices?x=1"),
        ("GET", "/devices?code=ABCDE-FGHJK"), ("GET", "/devices?notice=other"),
        ("GET", "/devices?notice=approved&x=1"), ("GET", "/devices?x=1&notice=approved"),
        ("POST", "/approvals/1-2-3/approve"), ("POST", f"/approvals/{proposal}/approve?x=1"),
        ("GET", f"/approvals/{proposal}/apply"), ("POST", f"/approvals/{proposal}/Approve"),
        ("POST", f"/approvals/{proposal}%2Fapprove"), ("POST", "/agent/pair/unknown"),
        ("GET", "/agent/pair/token"), ("GET", "/readyz"),
        ("GET", f"/account/passkey-proposals/{passkey}"),
        ("POST", f"/account/passkey-proposals/{passkey}?x=1"),
        ("POST", "/account/passkey-proposals/short"),
        ("POST", f"/account/passkey-proposals/{passkey}%2Fx"),
        ("POST", f"/account/passkey-proposals/{passkey}/extra"),
    ]
    for method, path in denied:
        status, _ = http_request(port, context, method, path)
        assert status == 404, (method, path, status)


CHECKS = 0


def check(condition, *context):
    """Count and assert one expectation of the login routing test."""
    global CHECKS
    assert condition, context
    CHECKS += 1


def exchange(port, context, method, path, headers=(), content_type=None, body=b""):
    """Send one request with exactly these headers; return status, headers and body."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}", "Connection: close", *headers]
    if content_type is not None:
        lines.append(f"Content-Type: {content_type}")
    if method == "POST":
        lines.append(f"Content-Length: {len(body)}")
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        with context.wrap_socket(connection, server_hostname=HOST) as encrypted:
            encrypted.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
            response = http.client.HTTPResponse(encrypted, method=method)
            response.begin()
            return response.status, response.msg, response.read()


# What a browser sends to the login routes, plus what a forger adds.
BROWSER_HEADERS = [
    "Origin: https://" + HOST,
    "Cookie: __Host-sinete-session=session-value; __Host-sinete-oidc=binding-value",
    "Sec-Fetch-Site: cross-site",
    "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "Sec-Fetch-Mode: navigate",
    "User-Agent: routing-test",
    "Accept-Language: pt-BR",
    "Referer: https://" + HOST + "/login",
]
FORGED_HEADERS = [
    "Forwarded: for=203.0.113.9;proto=http", "X-Forwarded-For: 203.0.113.9",
    "X-Forwarded-Host: forged.test", "X-Forwarded-Proto: http", "X-Forwarded-Port: 80",
    "X-Real-IP: 203.0.113.9", "Authorization: Bearer forged", "X-Sinete-Auth-Result: forged",
    "X-Sinete-Client-Address: 203.0.113.77",
]
# What every request of the case file carries besides its own headers.
REPLAY_HEADERS = [line for line in BROWSER_HEADERS if not line.startswith("Cookie:")] + FORGED_HEADERS
FRAMING_HEADERS = {"connection", "content-length", "transfer-encoding"}
# Moved to the Vault: method, exact URI, Content-Type of the request.
USER_ID = str(uuid4())
FORM = "application/x-www-form-urlencoded"
LOGIN_ROUTES = [
    ("POST", "/auth/oidc/login", "application/x-www-form-urlencoded"),
    ("GET", "/auth/oidc/callback?code=one-time&state=opaque", None),
    ("POST", "/auth/oidc/reauth", "application/json"),
    ("POST", "/auth/logout", "application/x-www-form-urlencoded"),
    # Slices L7 and L8, and the browser half of L9.
    ("POST", f"/admin/users/{USER_ID}/disable", FORM),
    ("POST", f"/admin/users/{USER_ID.upper()}/disable", FORM),
    ("POST", "/account/passkeys/start", "application/json"),
    ("POST", "/account/passkeys", "application/json"),
    ("POST", "/devices", FORM),
]
# The agent's pairing calls (slice L9): JSON, no browser headers.
MACHINE_ROUTES = [
    ("POST", "/agent/pair/start", "application/json"),
    ("POST", "/agent/pair/token", "application/json"),
    # Plan 0006: the certificates a person may use natively, and one signature.
    ("POST", "/agent/native/certificates", "application/json"),
    ("POST", "/agent/native/sign", "application/json"),
]
# The document an agent reads before it pairs: GET, no body, no cookie.
DISCOVERY_PATH = "/.well-known/sinete"
ALL_MOVED = LOGIN_ROUTES + MACHINE_ROUTES + [("GET", DISCOVERY_PATH, None)]
MACHINE_FORWARDED = {
    "host", "connection", "content-length", "transfer-encoding", "content-type", "origin",
    "sec-fetch-site", "accept", "x-sinete-client-address",
}
DISCOVERY_FORWARDED = {"host", "connection", "accept"}
LOGIN_FORWARDED = {
    "host", "connection", "content-length", "transfer-encoding", "content-type", "origin",
    "cookie", "sec-fetch-site", "accept", "x-sinete-client-address",
}
A1_FORWARDED = {
    "host", "connection", "content-length", "transfer-encoding", "content-type", "origin",
    "authorization",
}


def received_headers(body):
    """The Vault fixture's view of the request: lower-cased name to value, no repeats."""
    raw = body["rawHeaders"]
    names = [name.lower() for name in raw[0::2]]
    check(len(names) == len(set(names)), "a header arrived twice", raw)
    return dict(zip(names, raw[1::2]))


def hits(fixture):
    log = subprocess.run(["docker", "logs", fixture], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, check=True, timeout=20).stdout
    return [line[4:] for line in log.splitlines() if line.startswith("hit ")]


NEAR_MISSES = [
    ("GET", "/auth/oidc/callback/"), ("GET", "/auth/oidc/callback/extra"),
    ("POST", "/auth/oidc/login?x=1"), ("POST", "/auth/oidc/reauth?x=1"),
    ("POST", "/auth/logout?x=1"), ("POST", "/auth%2Foidc/login"),
    ("POST", "/auth/oidc%2Flogin"), ("POST", "/auth/oidc/%6Cogin"),
    ("POST", "/auth/oidc/Login"), ("GET", "/auth/oidc/login"),
    ("GET", "/auth/oidc/reauth"), ("POST", "/auth/oidc/callback"),
    ("HEAD", "/auth/oidc/callback"), ("GET", "/auth/logout"), ("POST", "/auth/logout/"),
    ("PUT", "/auth/oidc/login"), ("DELETE", "/auth/logout"),
    ("POST", f"/admin/users/{USER_ID}/disable/"), ("POST", f"/admin/users/{USER_ID}/disable?x=1"),
    ("POST", f"/admin/users/{USER_ID}%2Fdisable"), ("GET", f"/admin/users/{USER_ID}/disable"),
    ("POST", "/admin/users/not-a-uuid!/disable"), ("POST", "/admin/users//disable"),
    ("POST", "/admin/users/zz/disable"),
    ("POST", "/account/passkeys/"), ("POST", "/account/passkeys/start/"),
    ("POST", "/account/passkeys?x=1"), ("POST", "/account/passkeys/start?x=1"),
    ("POST", "/account%2Fpasskeys"), ("GET", "/account/passkeys"), ("PUT", "/account/passkeys"),
    ("POST", "/devices/"), ("POST", "/devices?x=1"), ("POST", "/devices%2F"), ("PUT", "/devices"),
    ("POST", "/agent/pair/start/"), ("POST", "/agent/pair/start?x=1"),
    ("POST", "/agent/pair%2Fstart"), ("POST", "/agent/pair/Token"), ("GET", "/agent/pair/start"),
    ("GET", "/agent/pair/token"), ("PUT", "/agent/pair/token"), ("POST", "/agent/pair/unknown"),
    ("POST", "/agent/native/sign/"), ("POST", "/agent/native/sign?x=1"),
    ("POST", "/agent/native/Sign"), ("POST", "/agent/native%2Fsign"), ("POST", "/agent/native"),
    ("POST", "/agent/native/certificates/"), ("POST", "/agent/native/certificates?x=1"),
    ("POST", "/agent/native/unknown"), ("GET", "/agent/native/sign"),
    ("GET", "/agent/native/certificates"), ("PUT", "/agent/native/sign"),
    # Reserved for the protocol step (plan 0003, 4.1): nothing is routed under /vault/.
    ("GET", "/vault/"), ("POST", "/vault/"), ("POST", "/vault/auth/oidc/login"),
    ("GET", "/vault/auth/oidc/callback?code=x"),
]
# Pages and routes that stay with the Console.
STAYS_WITH_CONSOLE = [
    ("GET", "/auth/reauth", None), ("GET", "/auth/session-status", None),
    ("GET", "/devices", None), ("HEAD", "/devices", None), ("GET", "/account", None),
    ("GET", "/admin/users", None), ("GET", "/admin/sso", None),
    ("GET", "/assets/custody-passkeys.js", None),
]


# Routes with no handler anywhere after L11 (the Console's local-passkey login,
# invitations and the OIDC link form), and the Console's own former handling of
# the moved routes: method, exact URI, Content-Type.
REMOVED_ROUTES = [
    # Plan 0006: the agent opens no portal, so nothing lists them.
    ("POST", "/agent/portals", "application/json"),
    ("POST", "/auth/oidc/link", FORM),
    ("POST", "/auth/login/start", "application/json"),
    ("POST", "/auth/login/finish", "application/json"),
    ("POST", "/auth/enroll/start", "application/json"),
    ("POST", "/auth/enroll/finish", "application/json"),
    ("POST", "/admin/invites", FORM),
    ("POST", f"/admin/invites/{USER_ID}/revoke", FORM),
    ("GET", "/claim", None),
    ("HEAD", "/claim", None),
    ("GET", "/claim?invite=x", None),
    # The Console used to serve the callback for HEAD as well as GET.
    ("HEAD", "/auth/oidc/callback", None),
    ("HEAD", "/auth/oidc/callback?code=one-time&state=opaque", None),
]


def verify_removed_routes(port, context, fixture):
    """Removed routes get 404 and reach neither the Console nor the Vault fixture."""
    before = len(hits(fixture))
    for method, path, content_type in REMOVED_ROUTES:
        status, _, _ = exchange(port, context, method, path, BROWSER_HEADERS, content_type)
        check(status == 404, method, path, status)
    check(len(hits(fixture)) == before, "a removed route reached an upstream")


def verify_login_to_vault(port, context, fixture):
    for method, path, content_type in LOGIN_ROUTES:
        headers = BROWSER_HEADERS + FORGED_HEADERS
        status, response, raw = exchange(port, context, method, path, headers, content_type)
        check(status == 200, method, path, status)
        body = json.loads(raw)
        check(body["fixture"] == "vault", method, path, body)
        check((body["method"], body["url"]) == (method, path), method, path, body)
        # The Vault fixture accepted the gateway's client certificate (its name).
        check(body["peer"] == "DNS:sinete-custody-gateway", method, path, body)
        sent = received_headers(body)
        check(set(sent) <= LOGIN_FORWARDED, method, path, sorted(set(sent) - LOGIN_FORWARDED))
        check(sent["host"] == HOST, method, path, sent)
        check(sent["cookie"] == BROWSER_HEADERS[1][len("Cookie: "):], method, path, sent)
        # A cross-site fetch arrives as sent, so the Vault can refuse it.
        check(sent["sec-fetch-site"] == "cross-site", method, path, sent)
        check(sent["accept"] == BROWSER_HEADERS[3][len("Accept: "):], method, path, sent)
        check(sent["origin"] == "https://" + HOST, method, path, sent)
        if content_type is not None:
            check(sent["content-type"] == content_type, method, path, sent)
        # Nothing forged or unneeded is carried upstream.
        check(not {"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
                   "x-forwarded-port", "x-real-ip", "authorization", "x-sinete-auth-result",
                   "user-agent", "referer", "accept-language"} & set(sent), method, path, sent)
        # The Vault's cookie reaches the browser on the login routes.
        check(response.get_all("Set-Cookie") == ["__Host-fixture=1; Path=/; Secure; HttpOnly; SameSite=Strict"],
              method, path, response.get_all("Set-Cookie"))

    # A request without the optional headers sends none of them: no empty values.
    status, _, raw = exchange(port, context, "POST", "/auth/oidc/login", [],
                              "application/x-www-form-urlencoded")
    check(status == 200, status)
    sent = received_headers(json.loads(raw))
    check(not {"cookie", "sec-fetch-site", "accept", "origin"} & set(sent), sent)
    # An empty POST without a Content-Type is also a form submission of no fields.
    status, _, raw = exchange(port, context, "POST", "/auth/logout", BROWSER_HEADERS)
    check(status == 200 and json.loads(raw)["fixture"] == "vault", status)

    # The /a1 location is unchanged: it still sends Authorization, still sends no
    # Cookie, fetch metadata or Accept, and still hides Set-Cookie.
    for method, path, content_type in [
        ("GET", "/a1/upload", None), ("POST", "/a1", "application/octet-stream"),
    ]:
        status, response, raw = exchange(port, context, method, path,
                                         BROWSER_HEADERS + FORGED_HEADERS, content_type)
        check(status == 200, method, path, status)
        body = json.loads(raw)
        check(body["fixture"] == "vault" and body["peer"] == "DNS:sinete-custody-gateway", body)
        sent = received_headers(body)
        check(set(sent) <= A1_FORWARDED, method, path, sorted(set(sent) - A1_FORWARDED))
        check(sent["authorization"] == "Bearer forged", sent)
        check(response.get_all("Set-Cookie") is None, method, path, response.get_all("Set-Cookie"))

    # Media types: the login routes take forms and JSON only.
    for content_type in ("text/plain", "application/octet-stream", "multipart/form-data; boundary=x"):
        status, _, _ = exchange(port, context, "POST", "/auth/oidc/login", BROWSER_HEADERS,
                                content_type)
        check(status == 415, content_type, status)

    # Near misses never reach an upstream; the old Console equivalents are not served.
    for method, path in NEAR_MISSES:
        status, _, _ = exchange(port, context, method, path, BROWSER_HEADERS,
                                "application/json" if method in ("POST", "PUT") else None)
        check(status == 404, method, path, status)

    # Routes of later slices still go to the Console.
    for method, path, content_type in STAYS_WITH_CONSOLE:
        status, _, raw = exchange(port, context, method, path, BROWSER_HEADERS, content_type)
        expected = b"" if method == "HEAD" else f"console fixture {method} {path}".encode("ascii")
        check(status == 200 and raw == expected, method, path, status, raw)

    verify_machine_to_vault(port, context, fixture)
    verify_discovery_to_vault(port, context, fixture)
    seen = hits(fixture)
    for method, path, _ in ALL_MOVED:
        check(f"vault {method} {path}" in seen, method, path)
        check(f"console {method} {path}" not in seen, method, path)
    for method, path in NEAR_MISSES:
        check(not any(line.endswith(f"{method} {path}") for line in seen), method, path)


def verify_machine_to_vault(port, context, fixture):
    """The agent's pairing calls: no Cookie ever, browser-originated calls reach the Vault to be refused."""
    for method, path, content_type in MACHINE_ROUTES:
        headers = [
            "Origin: https://" + HOST, "Sec-Fetch-Site: cross-site", "Accept: application/json",
            "User-Agent: routing-test", "Referer: https://" + HOST + "/devices",
        ] + FORGED_HEADERS
        status, response, raw = exchange(port, context, method, path, headers, content_type)
        check(status == 200, method, path, status)
        body = json.loads(raw)
        check(body["fixture"] == "vault" and (body["method"], body["url"]) == (method, path), body)
        check(body["peer"] == "DNS:sinete-custody-gateway", body)
        sent = received_headers(body)
        check(set(sent) <= MACHINE_FORWARDED, method, path, sorted(set(sent) - MACHINE_FORWARDED))
        check(sent["host"] == HOST and sent["content-type"] == content_type, sent)
        # Origin and a cross-site fetch arrive as sent, so the Vault can refuse them.
        check(sent["origin"] == "https://" + HOST, sent)
        check(sent["sec-fetch-site"] == "cross-site", sent)
        check(sent["accept"] == "application/json", sent)
        # The address is the one the gateway saw, never the client's own copy.
        check(sent["x-sinete-client-address"] != "203.0.113.77", sent)
        check(not {"cookie", "authorization", "forwarded", "x-forwarded-for", "x-real-ip",
                   "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
                   "x-sinete-auth-result", "user-agent", "referer"} & set(sent), sent)
        # Nothing here sets a cookie, and an upstream one is hidden.
        check(response.get_all("Set-Cookie") is None, method, path, response.get_all("Set-Cookie"))

        # What the shipped agent sends: a JSON body and nothing else.
        status, _, raw = exchange(port, context, method, path, ["Accept: */*"], content_type, b"{}")
        check(status == 200, method, path, status)
        sent = received_headers(json.loads(raw))
        check(set(sent) <= {"host", "connection", "content-length", "content-type", "accept",
                            "x-sinete-client-address"}, sent)

        # A request with a Cookie is refused by the gateway and reaches no upstream.
        before = len(hits(fixture))
        for cookie in ("Cookie: __Host-sinete-session=abc", "Cookie: a=b; c=d"):
            status, _, _ = exchange(port, context, method, path, [cookie], content_type)
            check(status == 403, method, path, cookie, status)
        check(len(hits(fixture)) == before, method, path)

        for other in ("text/plain", FORM, "application/octet-stream"):
            status, _, _ = exchange(port, context, method, path, [], other)
            check(status == 415, method, path, other, status)
        status, _, _ = exchange(port, context, method, path, [], None)
        check(status == 415, method, path, status)


def verify_discovery_to_vault(port, context, fixture):
    """gateway_serves_the_discovery_path: GET /.well-known/sinete reaches the Vault, bare."""
    headers = BROWSER_HEADERS + FORGED_HEADERS
    status, response, raw = exchange(port, context, "GET", DISCOVERY_PATH, headers)
    check(status == 200, status)
    body = json.loads(raw)
    check(body["fixture"] == "vault" and (body["method"], body["url"]) == ("GET", DISCOVERY_PATH), body)
    check(body["peer"] == "DNS:sinete-custody-gateway", body)
    sent = received_headers(body)
    check(set(sent) <= DISCOVERY_FORWARDED, sorted(set(sent) - DISCOVERY_FORWARDED))
    check(sent["host"] == HOST, sent)
    check(response.get_all("Set-Cookie") is None, response.get_all("Set-Cookie"))
    # Only that method and that exact path.
    before = len(hits(fixture))
    for method, path in [
        ("POST", DISCOVERY_PATH), ("GET", DISCOVERY_PATH + "/"), ("GET", DISCOVERY_PATH + "?x=1"),
        ("GET", "/.well-known/Sinete"), ("GET", "/.well-known/"), ("GET", "/.well-known/sinete.json"),
        ("GET", "/%2ewell-known/sinete"), ("PUT", DISCOVERY_PATH),
    ]:
        status, _, _ = exchange(port, context, method, path, [],
                                "application/json" if method in ("POST", "PUT") else None)
        check(status == 404, method, path, status)
    check(len(hits(fixture)) == before, "a near miss of the discovery path reached an upstream")


def verify_client_address(gateway, project, fixture):
    """The Vault gets the address of the TCP peer, not of the gateway's inner hop."""
    template = ('{{(index .NetworkSettings.Networks "' + project + '_custody").IPAddress}}')
    client = subprocess.check_output(
        ["docker", "inspect", "--format", template, fixture], text=True, timeout=10,
    ).strip()
    check(client != "", "the fixture has no address on the custody network")
    # The fixture container is the client: its address is known and not loopback.
    script = """
        const [host, servername, path, type] = process.argv.slice(1);
        const request = require("node:https").request({
            host, port: 8443, servername, path, method: "POST", rejectUnauthorized: false,
            headers: {
                Host: servername, "Content-Type": type, "Content-Length": 2,
                "X-Sinete-Client-Address": "203.0.113.77",
            },
        }, (response) => response.pipe(process.stdout));
        request.setTimeout(5000, () => request.destroy(new Error("timeout")));
        request.end("{}");
    """
    # The Vault also limits the devices form by address when no session is live.
    for _, path, content_type in MACHINE_ROUTES + [("POST", "/devices", FORM)]:
        raw = subprocess.check_output(
            ["docker", "exec", fixture, "node", "-e", script, gateway, HOST, path,
             content_type], timeout=20,
        )
        sent = received_headers(json.loads(raw))
        check(sent.get("x-sinete-client-address") == client, path, sent, client)


def replay(port, context, case):
    """Send one request of the case file; return status, headers and body."""
    body = b"x" * case.get("length", 0)
    lines = [f"{case['method']} {case['target']} HTTP/1.1", f"Host: {case.get('host', HOST)}",
             "Connection: close", *REPLAY_HEADERS]
    if "media" in case:
        lines.append(f"Content-Type: {case['media']}")
    if "cookie" in case:
        lines.append(f"Cookie: {case['cookie']}")
    if case.get("chunked"):
        lines.append("Transfer-Encoding: chunked")
        body = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    elif "length" in case:
        lines.append(f"Content-Length: {len(body)}")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=HOST) as encrypted:
            try:
                encrypted.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass  # Refused before the whole body was sent; the answer is there.
            response = http.client.HTTPResponse(encrypted, method=case["method"])
            response.begin()
            return response.status, response.msg, response.read()


def verify_route_cases(port, context, fixture):
    """route_cases_agree_with_nginx: NGINX does what the table in sinete-core says.

    Where route-exceptions.json lists a case, NGINX must do what is written there
    instead, so an exception that stopped being true fails too.
    """
    data = json.loads((DIRECTORY / "route-cases.json").read_text(encoding="utf-8"))
    exceptions = json.loads((DIRECTORY / "route-exceptions.json").read_text(encoding="utf-8"))
    nginx = {name: outcome for exception in exceptions.values()
             for name, outcome in exception["nginx"].items()}
    before = len(hits(fixture))
    reached = []
    cut = set()
    for case in data["cases"]:
        expected = nginx.pop(case["name"], case["expect"])
        status, response, raw = replay(port, context, case)
        rules = data["classes"].get(expected)
        if rules is None:
            check(status == expected, case, expected, status)
            if status == 413 and case.get("chunked"):
                # The length shows only while the body streams to the upstream.
                cut.add(len(reached))
            continue
        check(status == 200, case, expected, status)
        reached.append(f"{rules['upstream']} {case['method']} {case['target']}")
        # Only the Vault fixture answers with what it received.
        if rules["upstream"] == "vault":
            sent = set(received_headers(json.loads(raw))) - FRAMING_HEADERS
            absent = {name for name, field in (("content-type", "media"), ("cookie", "cookie"))
                      if field not in case}
            check(sent == set(rules["headers"]) - absent, case, sorted(sent))
            check((response.get_all("Set-Cookie") is not None) == rules["set_cookie"], case)
    check(not nginx, "exceptions without a case", sorted(nginx))
    seen = hits(fixture)[before:]
    for index, line in enumerate(reached):
        if index in cut and seen[index:index + 1] != [line]:
            del seen[index]
        check(seen[index:index + 1] == [line], "an upstream saw another request", line, seen[index:index + 1])
    check(len(seen) - len(reached) <= (len(reached) in cut), "a refused request reached an upstream", seen[len(reached):])
    return len(data["cases"])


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


def start_gateway(compose, env, name, extra_env=()):
    arguments = ["--publish", "127.0.0.1::8443", "-e", "EDGE_UPSTREAM=edge:7404"]
    for item in extra_env:
        arguments += ["-e", item]
    subprocess.run(
        compose + ["run", "--rm", "--no-deps", "--detach", "--name", name, *arguments, "gateway"],
        env=env, stdout=subprocess.DEVNULL, check=True, timeout=120,
    )
    address = subprocess.check_output(
        ["docker", "port", name, "8443/tcp"], text=True, timeout=10,
    ).strip()
    host, port_text = address.rsplit(":", 1)
    assert host == "127.0.0.1"
    return int(port_text)


def check_routing():
    with tempfile.TemporaryDirectory(prefix="sinete-routing-") as scratch:
        fixtures = generate_test_pki(scratch)
        project, compose, env = compose_project(scratch)
        gateway = project + "-gateway"
        fixture = project + "-fixture"
        try:
            port = start_gateway(compose, env, gateway)
            subprocess.run(
                ["docker", "run", "--rm", "--detach", "--name", fixture,
                 "--network", project + "_custody", "--network-alias", "console",
                 "--network-alias", "vault", "--network-alias", "edge",
                 "--volume", f"{fixtures}:/fixtures:ro",
                 FIXTURE_IMAGE, "node", "/fixtures/tls-fixture.js"],
                stdout=subprocess.DEVNULL, check=True, timeout=120,
            )

            browser = tls_context(fixtures, ["http/1.1"])
            wait_for_console(port, browser)
            verify_http_routes(port, browser)
            # The retired identifier and a near miss both stay with the Console.
            similar_alpn = tls_context(fixtures, ["sinete-edge/1", "sinete-edge2", "http/1.1"])
            assert http_request(port, similar_alpn, "GET", "/login") == (
                200, b"console fixture GET /login",
            )
            verify_edge(port, fixtures)
            print("Gateway HTTPS, exact HTTP routes, ALPN passthrough and device mTLS passed.")

            verify_login_to_vault(port, browser, fixture)
            verify_removed_routes(port, browser, fixture)
            verify_client_address(gateway, project, fixture)
            cases = verify_route_cases(port, browser, fixture)

            print(f"Login routes: {CHECKS} checks passed (Vault routes, removed routes).")
            print(f"Route table: {cases} requests agree with sinete-core.")
        finally:
            subprocess.run(["docker", "rm", "--force", fixture, gateway],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=30)
            subprocess.run(compose + ["down"], env=env, check=True, timeout=30)


if __name__ == "__main__":
    check_startup()
    check_routing()
