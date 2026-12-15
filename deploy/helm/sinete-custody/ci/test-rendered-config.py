"""Check the TOML and private listeners in rendered Custody agent deployments."""

import json
import re
import shlex
import sys
import tomllib
from urllib.parse import urlsplit


def origin_parts(origin):
    """The host and the authority of a public origin: what the gateway's PUBLIC_HOST and PUBLIC_AUTHORITY must be."""
    parts = urlsplit(origin)
    assert parts.scheme == "https" and parts.path == "" and not parts.query and not parts.fragment, origin
    return parts.hostname, parts.netloc


def check_origin_agreement(origins, gateway_env):
    """Every process file writes the same public_origin, and the gateway derives PUBLIC_HOST and PUBLIC_AUTHORITY from it."""
    assert len(set(origins)) == 1, origins
    host, authority = origin_parts(origins[0])
    assert gateway_env["PUBLIC_HOST"] == host, (gateway_env["PUBLIC_HOST"], host)
    assert gateway_env["PUBLIC_AUTHORITY"] == authority, (gateway_env["PUBLIC_AUTHORITY"], authority)


def check_agent(contents, storage, console_address, vault_host):
    console, vault, edge = (tomllib.loads(contents[name]) for name in ("console", "vault", "edge"))
    internal_vault = f"https://{vault_host}:7411"

    for config in (console, vault, edge):
        assert "unsafe" not in config, "no unsafe switch is on in a deployment profile"
    assert vault["public_origin"] == console["public_origin"]
    assert vault["vault"]["custody_rpc_only"] is True
    assert vault["vault"]["listen"] == "127.0.0.1:7412"
    assert vault["vault"]["grpc_listen"] == "0.0.0.0:7411"
    rpc_db = vault["vault"]["database"]
    custody = vault["vault"]["custody"]
    assert custody["listen"] == "0.0.0.0:7445"
    assert rpc_db["url_file"] == custody["database_url_file"] == storage["url"]
    assert rpc_db["ca_cert"] == custody["database_ca_cert"] == storage["ca"]

    assert console["console"]["listen"] == console_address
    assert console["console"]["approval_vault_endpoint"] == internal_vault
    assert console["console"]["usage_approval_quorum"] == vault["vault"]["approvals"]["required"] == 2
    assert console["database"]["console_url_file"] == storage["url"]
    assert console["database"]["ca_file"] == storage["ca"]

    assert edge["edge"]["listen"] == "0.0.0.0:7402"
    proxy = edge["edge"]["proxy"]
    assert proxy["listen"] == "0.0.0.0:7404"
    assert proxy["client_auth"]["kind"] == "mtls"
    assert edge["edge_services"]["vault_endpoint"] == internal_vault
    assert edge["database"]["edge_url_file"] == storage["url"]
    assert edge["database"]["ca_file"] == storage["ca"]

    grpc_paths = vault["vault"]["tls"]
    for identity in (console["console_services"], edge["edge_services"]["identity"]):
        assert identity["ca_file"] == grpc_paths["ca_cert"]
        assert identity["certificate_file"] == grpc_paths["cert"]
        assert identity["private_key_file"] == grpc_paths["key"]
    assert "kek_file" not in edge["edge_services"]["identity"]
    assert "kek_file" not in console["console_services"]

    pack = "/etc/sinete/packs/pack.toml"
    assert custody["application_pack"] == console["console"]["application_pack"] == edge["edge"]["application_pack"] == pack
    applications = ["br/ecac"]
    assert custody["application_ids"] == console["console"]["application_ids"] == applications
    assert proxy["packs"] == [{"path": pack, "applications": applications}]
    return custody, console, vault


def check_helm(data):
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    configs = {
        name: resources["ConfigMap", f"sinete-custody-{name}"]["data"]["sinete.toml"]
        for name in ("console", "vault", "edge")
    }
    custody, console, vault = check_agent(
        configs,
        {"url": "/run/secrets/sinete/db/url", "ca": "/run/secrets/sinete/db/ca.crt"},
        "0.0.0.0:7403",
        "sinete-custody-vault.custody.svc.cluster.local",
    )
    gateway = pod_of(resources, "gateway")["containers"][0]
    check_origin_agreement(
        [console["public_origin"], vault["public_origin"]],
        {var["name"]: var.get("value") for var in gateway["env"]},
    )
    pod = resources["Deployment", "sinete-custody-vault"]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    assert {port["name"]: port["containerPort"] for port in container["ports"]} == {
        "https": 7445, "health": 7401, "grpc": 7411,
    }
    assert custody["health_listen"] == "0.0.0.0:7401"
    assert container["startupProbe"]["tcpSocket"] == {"port": "grpc"}
    assert container["livenessProbe"]["httpGet"] == {"scheme": "HTTP", "path": "/livez", "port": "health"}
    assert container["readinessProbe"]["httpGet"] == {"scheme": "HTTP", "path": "/readyz", "port": "health"}
    secrets = next(vol["projected"]["sources"] for vol in pod["volumes"] if vol["name"] == "secrets")
    assert {"db/url", "db/ca.crt"} <= {item["path"] for source in secrets for item in source["secret"]["items"]}
    vault_service = resources["Service", "sinete-custody-vault"]["spec"]
    assert vault_service["type"] == "ClusterIP"
    assert {port["name"]: port["port"] for port in vault_service["ports"]} == {"https": 7445, "grpc": 7411}
    gateway_service = resources["Service", "sinete-custody-gateway"]["spec"]
    assert [port["port"] for port in gateway_service["ports"]] == [443]

OIDC_RULES = {
    "cidr": [
        {"to": [{"ipBlock": {"cidr": "192.0.2.20/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
    ],
    "selector": [
        {
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "identity"}},
                "podSelector": {"matchLabels": {"app": "keycloak"}},
            }],
            "ports": [{"protocol": "TCP", "port": 8443}],
        },
    ],
}


def pod_of(resources, component):
    return resources["Deployment", f"sinete-custody-{component}"]["spec"]["template"]["spec"]


def projected_sources(pod):
    """Map each projected file path to its (Secret name, key) without reading any value."""
    volume = next(vol for vol in pod["volumes"] if vol["name"] == "secrets")
    assert volume["projected"]["defaultMode"] == 0o440
    return {
        item["path"]: (source["secret"]["name"], item["key"])
        for source in volume["projected"]["sources"]
        for item in source["secret"]["items"]
    }


def check_login_wiring(data, max_connections, optional, oidc, private=False, replicas=1, drain=False):
    """The Vault carries the login inputs, the Console carries none, and the source is wired.

    `optional` is "with" when the CA and client-secret Secrets are set, "without" when not.
    `oidc` names which `oidcEgress` form the profile uses (a key of OIDC_RULES).
    """
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    vault_host = "sinete-custody-vault.custody.svc.cluster.local"
    config_paths = "/run/secrets/sinete/oidc"
    with_optional = optional == "with"

    # Replicas (D10): the Vault shares its login state; the Console's count is a value (default 1).
    console_deployment = resources["Deployment", "sinete-custody-console"]["spec"]
    assert resources["Deployment", "sinete-custody-vault"]["spec"]["replicas"] == 2
    if replicas == 1:
        assert console_deployment["replicas"] == 1
        assert console_deployment["strategy"] == {"type": "Recreate"}
    else:
        assert console_deployment["replicas"] == replicas
        assert console_deployment["strategy"]["rollingUpdate"] == {"maxUnavailable": 0, "maxSurge": 1}

    # Console configuration: the source and the session endpoint on the custody listener.
    console = tomllib.loads(resources["ConfigMap", "sinete-custody-console"]["data"]["sinete.toml"])
    assert "unsafe" not in console and "login" not in console
    gateway = console["console"]["custody_gateway"]
    assert gateway["session_url"] == f"https://{vault_host}:7445/internal/login/session"
    assert gateway["delete_url"] == f"https://{vault_host}:7445/a1/delete"
    assert gateway["ca_path"] == "/run/secrets/sinete/vault/ca.crt"
    assert gateway["cert_path"] == "/run/secrets/sinete/vault/tls.crt"
    assert gateway["key_path"] == "/run/secrets/sinete/vault/tls.key"

    # The Console's readiness is /readyz, which asks the
    # Vault's /internal/login/ready, so it does not go ready against an old Vault Pod.
    console_container = pod_of(resources, "console")["containers"][0]
    assert console_container["readinessProbe"]["httpGet"] == {"scheme": "HTTPS", "path": "/readyz", "port": "https"}
    assert console_container["startupProbe"]["httpGet"]["path"] == "/livez"
    assert console_container.get("lifecycle") == ({"preStop": {"sleep": {"seconds": 10}}} if drain else None)
    for component in ("vault", "gateway"):
        assert "lifecycle" not in pod_of(resources, component)["containers"][0]

    # The release cache is a key of the Console's table, never an environment variable.
    cache_volume = any(volume["name"] == "release-cache" for volume in pod_of(resources, "console")["volumes"])
    assert console["console"].get("release_cache_dir") == ("/var/lib/sinete/releases" if cache_volume else None)

    # Vault configuration: the top-level [login] table and the pool; no environment variable carries a path.
    vault = tomllib.loads(resources["ConfigMap", "sinete-custody-vault"]["data"]["sinete.toml"])
    custody = vault["vault"]["custody"]
    assert custody["database_max_connections"] == max_connections
    assert vault["login"]["policy_file"] == f"{config_paths}/config.toml"
    assert vault["login"].get("ca_file") == (f"{config_paths}/ca.crt" if with_optional else None)
    assert set(vault["login"]) <= {"policy_file", "ca_file"}
    # The private-address switch is the Vault's [unsafe] table, and only when the value is on.
    assert vault.get("unsafe", {}).get("private_idp_addresses") is (True if private else None)
    assert set(vault.get("unsafe", {})) <= {"private_idp_addresses"}
    assert "private_idp_addresses" not in json.dumps(console)
    assert vault["public_origin"] == console["public_origin"] == "https://custody.example.test"
    for component in ("console", "vault"):
        env = pod_of(resources, component)["containers"][0].get("env", [])
        assert not any(var["name"].startswith("SINETE_") for var in env), env

    # Mounts: read-only, mode 0440, no environment secrets.
    for component in ("console", "vault"):
        container = pod_of(resources, component)["containers"][0]
        assert {"name": "secrets", "mountPath": "/run/secrets/sinete", "readOnly": True} in container["volumeMounts"]
        assert not any("valueFrom" in var for var in container.get("env", []))
    console_files = projected_sources(pod_of(resources, "console"))
    vault_files = projected_sources(pod_of(resources, "vault"))
    expected = {"oidc/config.toml": ("sinete-custody-oidc", "oidc.toml")}
    if with_optional:
        expected["oidc/ca.crt"] = ("test-oidc-ca", "ca.crt")
        expected["oidc/client-secret"] = ("test-oidc-client-secret", "client-secret")
    # The Vault mounts the provider's files; the Console mounts none of them (L11).
    assert {path: ref for path, ref in vault_files.items() if path.startswith("oidc/")} == expected
    assert not [path for path in console_files if path.startswith("oidc/")]
    assert not any("OIDC" in var["name"] for var in console_container.get("env", []))
    # The Vault's own mounts are still there.
    assert {"server/tls.crt", "server/tls.key", "clients/ca.crt", "db/url", "kek/key"} <= vault_files.keys()
    # Secret names appear only as projections, never in a ConfigMap.
    for name, resource in resources.items():
        if name[0] == "ConfigMap":
            assert "test-oidc-client-secret" not in json.dumps(resource)

    # NetworkPolicy: the Vault's egress after DNS and the database is the oidcEgress rules; the Console has none of them.
    rules = OIDC_RULES[oidc]
    vault_egress = resources["NetworkPolicy", "sinete-custody-vault"]["spec"]["egress"]
    console_egress = resources["NetworkPolicy", "sinete-custody-console"]["spec"]["egress"]
    assert vault_egress[0]["ports"] == [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]
    assert vault_egress[1]["ports"] == [{"protocol": "TCP", "port": 5432}]
    assert vault_egress[2:] == rules
    for rule in rules:
        assert rule not in console_egress


def check_gateway(data, chart_template, compose_template):
    """The moved routes go to the Vault unconditionally.

    Compose and the chart ship the same NGINX template (both are read and
    compared here). There is no `LOGIN_UPSTREAM` variable and no rollback map.
    """
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    with open(chart_template, encoding="utf-8") as chart, open(compose_template, encoding="utf-8") as compose:
        template = chart.read()
        assert template == compose.read()
    rendered = resources["ConfigMap", "sinete-custody-gateway"]["data"]["default.conf.template"]
    assert rendered.strip() == template.strip()
    assert "LOGIN_UPSTREAM" not in template and "console_login_route" not in template
    assert "~^POST:/auth/oidc/login$" in template
    container = pod_of(resources, "gateway")["containers"][0]
    env = {var["name"]: var.get("value") for var in container["env"]}
    assert "LOGIN_UPSTREAM" not in env
    assert "LOGIN_UPSTREAM" not in env["NGINX_ENVSUBST_FILTER"]
    console_map = template.split("map \"$request_method:$request_uri\" $console_route {")[1].split("\n}\n")[0]
    for moved in ("auth/oidc/callback", "oidc/(?:login|reauth", "auth/(?:logout", "/disable",
                  "account/passkeys(?:", "agent/pair", "POST|HEAD", "(?:GET|HEAD|POST):/devices",
                  "claim", "invites", "oidc/link", "enroll"):
        assert moved not in console_map, moved
    # The pages stay in it (GET /devices with no query or with one of the three
    # notices the Vault's 303 names), and POST /devices is not matched by it.
    assert "~^(?:GET|HEAD):/devices(?:\\?notice=(?:approved|revoked|revoked_own|released|invalid))?$ 1;" in console_map
    vault_map = template.split('$vault_login_route {')[1].split("\n}\n")[0]
    machine_map = template.split('$vault_machine_route {')[1].split("\n}\n")[0]
    for route in ("/admin/users/[0-9A-Fa-f-]+/disable$", "/account/passkeys(?:/start)?$", "POST:/devices$"):
        assert route in vault_map, route
    assert "agent/pair/(?:start|token)$" in machine_map
    assert "agent/native/(?:certificates|sign)$" in machine_map
    assert "agent/native" not in console_map and "agent/native" not in vault_map
    assert "agent/pair" not in vault_map


def policy_file(config):
    """The policy file a service's rendered TOML names (the one place that knows the key)."""
    return tomllib.loads(config)["login"]["policy_file"]


def readme_policy_commands(readme, services):
    """The `docker compose ... run` commands of a guide that run a policy command.

    Returns (command, service, config target or None, words) for each one. The
    service is the first word after `run` that is a Compose service.
    """
    with open(readme, encoding="utf-8") as handle:
        text = re.sub(r"\\\n\s*", " ", handle.read())
    found = []
    for line in text.splitlines():
        if "docker compose" not in line or " run " not in line:
            continue
        words = shlex.split(line)
        commands = [word for word in words if word in ("bootstrap", "check-policy", "activate-policy", "policy-status")]
        if not commands:
            continue
        service = next(word for word in words[words.index("run") + 1:] if word in services)
        target = words[words.index("--config") + 1] if "--config" in words else None
        found.extend((command, service, target, words) for command in commands)
    return found


def check_policy_commands(data, configs, guides):
    """The service the README runs the policy commands in has the policy file.

    `check-policy` and `activate-policy` read the file named by the service's
    own configuration, so the service must mount it where that configuration says
    and must be run with its own configuration. The Console has no policy file.
    """
    commands = [command for guide in guides for command in readme_policy_commands(guide, data["services"])]
    assert {command for command, *_ in commands} == {"bootstrap", "check-policy", "activate-policy", "policy-status"}, commands
    for command, service, target, words in commands:
        mounts = {mount["target"]: mount["source"] for mount in data["services"][service]["volumes"]}
        if command == "policy-status":
            continue  # reads the database only
        assert target == f"/etc/sinete/{service}.toml", (command, service, target)
        assert service in configs, (command, service)
        assert policy_file(configs[service]) in mounts, (command, service, "has no policy file mounted")
        assert mounts[policy_file(configs[service])].endswith("/oidc.toml"), (command, service)
        if command == "bootstrap":
            assert words[words.index("--database-url-file") + 1] == "/run/sinete-operator/db-url"
            assert "/run/sinete-operator" not in mounts
    console_mounts = {mount["target"] for mount in data["services"]["console"]["volumes"]}
    assert not any("oidc" in target for target in console_mounts), console_mounts


def check_compose(data, guides):
    configs = {}
    for name in ("console", "vault", "edge"):
        service = data["services"][name]
        target = f"/etc/sinete/{name}.toml"
        assert service["command"] == ["--config", target, name]
        assert not service.get("ports")
        configured = next(mount for mount in service["configs"] if mount["target"] == target)
        configs[name] = data["configs"][configured["source"]]["content"]
    _, console, vault = check_agent(
        configs,
        {"url": "/run/sinete/db-url", "ca": "/run/sinete/postgres-ca.crt"},
        "0.0.0.0:7443",
        "vault",
    )
    assert [str(port["published"]) for port in data["services"]["gateway"]["ports"]] == ["443"]
    # The gateway derives PUBLIC_HOST and PUBLIC_AUTHORITY from the origin both files write.
    gateway_env = data["services"]["gateway"]["environment"]
    check_origin_agreement([console["public_origin"], vault["public_origin"]], gateway_env)
    assert console["public_origin"] == "https://custody.example.test"
    # The profile publishes port 443 only, so the origin has no port and the
    # authority is the host (the lab, whose origin has a port, is checked in
    # deploy/local-sso/test_gateway_origin.py).
    assert gateway_env["PUBLIC_HOST"] == gateway_env["PUBLIC_AUTHORITY"] == "custody.example.test"
    # The Compose Vault carries the login endpoints: its [login] table names the
    # policy file and the Console reads sessions through it. The gateway sends the
    # login routes to the Vault; no other value of the variable routes them.
    assert console["console"]["custody_gateway"]["session_url"] == "https://vault:7445/internal/login/session"
    assert vault["login"]["policy_file"] == "/run/sinete-oidc/config.toml"
    # The release cache is console/releases/ of the provisioned state, mounted read-only with it.
    assert console["console"]["release_cache_dir"] == "/run/sinete/releases"
    assert "LOGIN_UPSTREAM" not in gateway_env
    for name, service in data["services"].items():
        assert not any(key.startswith("SINETE_") for key in service.get("environment", {})), name
    vault_mounts = {mount["target"]: mount["source"] for mount in data["services"]["vault"]["volumes"]}
    assert vault_mounts["/run/sinete-oidc/config.toml"] == "/run/test-custody/console/oidc.toml"
    check_policy_commands(data, configs, guides)


def check_policy_job(data, with_ca, private, bootstrap):
    """The policy Job reads the same three top-level settings as the Vault, from its ConfigMap and no variable."""
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    config = tomllib.loads(resources["ConfigMap", "sinete-custody-policy"]["data"]["sinete.toml"])
    assert set(config) <= {"public_origin", "login", "unsafe"}, config.keys()
    assert config["public_origin"] == "https://custody.example.test"
    assert config["login"]["policy_file"] == "/run/secrets/sinete/oidc/config.toml"
    assert config["login"].get("ca_file") == ("/run/secrets/sinete/oidc/ca.crt" if with_ca else None)
    assert config.get("unsafe", {}) == ({"private_idp_addresses": True} if private else {})
    job = next(resource for (kind, _), resource in resources.items() if kind == "Job")
    container = job["spec"]["template"]["spec"]["containers"][0]
    assert "env" not in container, container.get("env")
    command = "bootstrap" if bootstrap else "activate-policy"
    args = container["args"]
    assert args[:3] == ["--config", "/etc/sinete/config/sinete.toml", command]
    if bootstrap:
        assert "--expected-revision" not in args
        assert "--initial-admin-subject=fixture-subject" in args
        pod = job["spec"]["template"]["spec"]
        database = next(volume for volume in pod["volumes"] if volume["name"] == "database")
        assert database["projected"]["sources"][0]["secret"]["name"] == "sinete-custody-migration-db"
        policy = resources["NetworkPolicy", "sinete-custody-bootstrap"]
        assert "192.0.2.20/32" in str(policy["spec"]["egress"])


if __name__ == "__main__":
    if sys.argv[1] == "policy":
        check_policy_job(json.load(sys.stdin), "with-ca" in sys.argv[2:], "private" in sys.argv[2:], "bootstrap" in sys.argv[2:])
    elif sys.argv[1] == "login":
        connections, optional, oidc = sys.argv[2:5]
        extra = sys.argv[5:]
        private = "private" in extra
        replicas = next((int(arg.split("=")[1]) for arg in extra if arg.startswith("replicas=")), 1)
        check_login_wiring(json.load(sys.stdin), int(connections), optional, oidc, private, replicas, "drain" in extra)
    elif sys.argv[1] == "gateway":
        check_gateway(json.load(sys.stdin), *sys.argv[2:4])
    elif sys.argv[1] == "compose":
        check_compose(json.load(sys.stdin), sys.argv[2:])
    else:
        {"helm": check_helm}[sys.argv[1]](json.load(sys.stdin))
