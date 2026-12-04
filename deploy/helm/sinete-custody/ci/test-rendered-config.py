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


if __name__ == "__main__":
    {"helm": check_helm, "compose": check_compose}[sys.argv[1]](json.load(sys.stdin))
