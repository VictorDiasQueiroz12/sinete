"""Check the TOML and private listeners in rendered Custody agent deployments."""

import json
import sys
import tomllib


def check_agent(contents, storage, console_address, vault_host):
    console, vault, edge = (tomllib.loads(contents[name]) for name in ("console", "vault", "edge"))
    internal_vault = f"https://{vault_host}:7411"

    assert vault["vault"]["custody_rpc_only"] is True
    assert vault["vault"]["listen"] == "127.0.0.1:7412"
    assert vault["vault"]["grpc_listen"] == "0.0.0.0:7411"
    rpc_db = vault["vault"]["database"]
    custody = vault["vault"]["custody"]
    assert custody["listen"] == "0.0.0.0:7445"
    assert rpc_db["url_file"] == custody["database_url_file"] == storage["url"]
    assert rpc_db["ca_cert"] == custody["database_ca_cert"] == storage["ca"]
    assert not rpc_db.get("disable_tls_for_local_dev", False)
    assert not custody.get("disable_database_tls_for_local_dev", False)

    assert console["console"]["listen"] == console_address
    assert console["console"]["sso_only"] is True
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
    assert edge["edge_services"]["identity"]["kek_file"]

    pack = "/etc/sinete/packs/pack.toml"
    assert custody["application_pack"] == console["console"]["application_pack"] == edge["edge"]["application_pack"] == pack
    applications = ["br/ecac"]
    assert custody["application_ids"] == console["console"]["application_ids"] == applications
    assert proxy["packs"] == [{"path": pack, "applications": applications}]
    return custody


def check_helm(data):
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    configs = {
        name: resources["ConfigMap", f"sinete-custody-{name}"]["data"]["sinete.toml"]
        for name in ("console", "vault", "edge")
    }
    custody = check_agent(
        configs,
        {"url": "/run/secrets/sinete/db/url", "ca": "/run/secrets/sinete/db/ca.crt"},
        "0.0.0.0:7403",
        "sinete-custody-vault.custody.svc.cluster.local",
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


def check_login_wiring(data, session_source, max_connections, optional, oidc, private=False):
    """The Vault carries the login inputs, the Console keeps its own, and the source is wired.

    `optional` is "with" when the CA and client-secret Secrets are set, "without" when not.
    `oidc` names which `oidcEgress` form the profile uses (a key of OIDC_RULES).
    """
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    vault_host = "sinete-custody-vault.custody.svc.cluster.local"
    config_paths = "/run/secrets/sinete/oidc"
    with_optional = optional == "with"

    # Replicas (D10): the Vault shares its login state, the Console keeps its own.
    console_deployment = resources["Deployment", "sinete-custody-console"]["spec"]
    assert resources["Deployment", "sinete-custody-vault"]["spec"]["replicas"] == 2
    assert console_deployment["replicas"] == 1
    assert console_deployment["strategy"] == {"type": "Recreate"}

    # Console configuration: the source and the session endpoint on the custody listener.
    console = tomllib.loads(resources["ConfigMap", "sinete-custody-console"]["data"]["sinete.toml"])
    assert console["console"]["session_source"] == session_source
    gateway = console["console"]["custody_gateway"]
    assert gateway["session_url"] == f"https://{vault_host}:7445/internal/login/v1/session"
    assert gateway["delete_url"] == f"https://{vault_host}:7445/a1/delete"
    assert gateway["ca_path"] == "/run/secrets/sinete/vault/ca.crt"
    assert gateway["cert_path"] == "/run/secrets/sinete/vault/tls.crt"
    assert gateway["key_path"] == "/run/secrets/sinete/vault/tls.key"

    # The Console's readiness is /readyz, which with session_source = "vault" asks the
    # Vault's /internal/login/v1/ready, so it does not go ready against an old Vault Pod.
    console_container = pod_of(resources, "console")["containers"][0]
    assert console_container["readinessProbe"]["httpGet"] == {"scheme": "HTTPS", "path": "/readyz", "port": "https"}
    assert console_container["startupProbe"]["httpGet"]["path"] == "/livez"

    # Vault configuration: its own OIDC inputs and pool, the Console's variable names unused.
    vault = tomllib.loads(resources["ConfigMap", "sinete-custody-vault"]["data"]["sinete.toml"])
    custody = vault["vault"]["custody"]
    assert custody["database_max_connections"] == max_connections
    assert custody["oidc_config_file"] == f"{config_paths}/config.toml"
    assert custody.get("oidc_ca_file") == (f"{config_paths}/ca.crt" if with_optional else None)
    # allow_private_addresses is on the Vault only, and only when the value is on.
    assert custody.get("allow_private_addresses") is (True if private else None)
    assert "allow_private_addresses" not in json.dumps(console)
    vault_container = pod_of(resources, "vault")["containers"][0]
    assert not any(var["name"].startswith("SINETE_CONSOLE_OIDC") for var in vault_container.get("env", []))

    # Mounts: same Secrets and files as the Console, read-only, mode 0440, no environment secrets.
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
    for files in (console_files, vault_files):
        assert {path: ref for path, ref in files.items() if path.startswith("oidc/")} == expected
    # The Vault's own mounts are still there.
    assert {"server/tls.crt", "server/tls.key", "clients/ca.crt", "db/url", "kek/key"} <= vault_files.keys()
    # Secret names appear only as projections, never in a ConfigMap.
    for name, resource in resources.items():
        if name[0] == "ConfigMap":
            assert "test-oidc-client-secret" not in json.dumps(resource)

    # NetworkPolicy: the Vault's only new egress is the oidcEgress rules; the Console keeps them.
    rules = OIDC_RULES[oidc]
    vault_egress = resources["NetworkPolicy", "sinete-custody-vault"]["spec"]["egress"]
    console_egress = resources["NetworkPolicy", "sinete-custody-console"]["spec"]["egress"]
    assert vault_egress[0]["ports"] == [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]
    assert vault_egress[1]["ports"] == [{"protocol": "TCP", "port": 5432}]
    assert vault_egress[2:] == rules
    assert console_egress[-len(rules):] == rules


def check_gateway(data, upstream, chart_template, compose_template):
    """The gateway selects the login upstream by one environment value.

    Compose and the chart ship the same NGINX template (the chart's copy is a
    link to the Compose file; both are read and compared here). The Deployment
    gets `LOGIN_UPSTREAM`, and the variable is among those NGINX substitutes.
    """
    resources = {(r["kind"], r["metadata"]["name"]): r for r in data if r}
    with open(chart_template, encoding="utf-8") as chart, open(compose_template, encoding="utf-8") as compose:
        template = chart.read()
        assert template == compose.read()
    rendered = resources["ConfigMap", "sinete-custody-gateway"]["data"]["default.conf.template"]
    assert rendered.strip() == template.strip()
    # Both routes of the switch are in the template and keyed on the variable.
    assert template.count('"${LOGIN_UPSTREAM}:$request_method:$request_uri"') == 2
    assert "~^vault:POST:/auth/oidc/login$" in template
    assert "~^console:POST:/auth/(?:logout|oidc/(?:login|reauth))$" in template
    container = pod_of(resources, "gateway")["containers"][0]
    env = {var["name"]: var.get("value") for var in container["env"]}
    assert env["LOGIN_UPSTREAM"] == upstream
    assert "|LOGIN_UPSTREAM|" in env["NGINX_ENVSUBST_FILTER"]
    # The moved routes are no longer in the Console map: only the selected map serves them.
    console_map = template.split("map \"$request_method:$request_uri\" $console_route {")[1].split("\n}\n")[0]
    for moved in ("auth/oidc/callback", "oidc/(?:login|reauth", "auth/(?:logout", "/disable",
                  "account/passkeys", "agent/pair", "POST|HEAD", "(?:GET|HEAD|POST):/devices"):
        assert moved not in console_map, moved
    # The pages stay in it, and POST /devices is not matched by it.
    assert "~^(?:GET|HEAD):/devices$ 1;" in console_map
    # The rollback map gives the Console every moved route back, the Vault maps
    # list the same routes, and the machine routes have their own map.
    rollback = template.split('$console_login_route {')[1].split("\n}\n")[0]
    vault_map = template.split('$vault_login_route {')[1].split("\n}\n")[0]
    machine_map = template.split('$vault_machine_route {')[1].split("\n}\n")[0]
    for route in ("account/passkeys(?:/start)?", "agent/pair/(?:start|token)|devices", "/admin/users/[0-9A-Fa-f-]+/disable"):
        assert route in rollback, route
    for route in ("/admin/users/[0-9A-Fa-f-]+/disable$", "/account/passkeys(?:/start)?$", "POST:/devices$"):
        assert route in vault_map, route
    assert "agent/pair/(?:start|token)$" in machine_map and "~^vault:" in machine_map
    assert "agent/pair" not in vault_map


def check_compose(data):
    configs = {}
    for name in ("console", "vault", "edge"):
        service = data["services"][name]
        target = f"/etc/sinete/{name}.toml"
        assert service["command"] == ["--config", target, name]
        assert not service.get("ports")
        configured = next(mount for mount in service["configs"] if mount["target"] == target)
        configs[name] = data["configs"][configured["source"]]["content"]
    check_agent(
        configs,
        {"url": "/run/sinete/db-url", "ca": "/run/sinete/postgres-ca.crt"},
        "0.0.0.0:7443",
        "vault",
    )
    assert [str(port["published"]) for port in data["services"]["gateway"]["ports"]] == ["443"]
    # The Compose Vault carries the login endpoints: it reads the Console's OIDC
    # file and the Console reads sessions through it. The gateway sends the login
    # routes to the Vault unless SINETE_CUSTODY_LOGIN_UPSTREAM says otherwise.
    console = tomllib.loads(configs["console"])
    assert console["console"]["session_source"] == "vault"
    assert console["console"]["custody_gateway"]["session_url"] == "https://vault:7445/internal/login/v1/session"
    assert tomllib.loads(configs["vault"])["vault"]["custody"]["oidc_config_file"] == "/run/sinete-oidc/config.toml"
    assert data["services"]["gateway"]["environment"]["LOGIN_UPSTREAM"] == "vault"
    vault_mounts = {mount["target"]: mount["source"] for mount in data["services"]["vault"]["volumes"]}
    assert vault_mounts["/run/sinete-oidc/config.toml"] == "/run/test-custody/console/oidc.toml"


if __name__ == "__main__":
    if sys.argv[1] == "login":
        source, connections, optional, oidc = sys.argv[2:6]
        private = sys.argv[6:] == ["private"]
        check_login_wiring(json.load(sys.stdin), source, int(connections), optional, oidc, private)
    elif sys.argv[1] == "gateway":
        check_gateway(json.load(sys.stdin), *sys.argv[2:5])
    else:
        {"helm": check_helm, "compose": check_compose}[sys.argv[1]](json.load(sys.stdin))
