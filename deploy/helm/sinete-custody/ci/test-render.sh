#!/usr/bin/env bash
set -euo pipefail

helm_bin=${1:-helm}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
chart="$here/.."
compose="$here/../../../custody-gateway"

render() {
    "$helm_bin" template sinete "$chart" --namespace custody "$@"
}

yaml_to_json() {
    ruby -ryaml -rjson -e 'puts JSON.generate(YAML.load_stream(STDIN.read))'
}

# check_gateway <rendered manifests> <vault|console>
check_gateway() {
    printf '%s\n' "$1" | yaml_to_json | python3 "$here/test-rendered-config.py" gateway "$2" "$here/../files/default.conf.template" "$compose/default.conf.template"
}

# check_login <rendered manifests> <session_source> <max connections> <with|without> <cidr|selector>
check_login() {
    printf '%s\n' "$1" | yaml_to_json | python3 "$here/test-rendered-config.py" login "${@:2}"
}

base=$(render --values "$here/values.yaml")
[[ "$base" == *'name: EDGE_UPSTREAM, value: "127.0.0.1:1"'* ]]
[[ "$base" != *'name: sinete-custody-edge'* ]]
[[ "$base" != *'custody_rpc_only = true'* ]]
check_login "$base" vault 10 with cidr
check_gateway "$base" vault

agent=$(render --values "$here/agent-values.yaml")
[[ "$agent" == *'name: sinete-custody-edge'* ]]
[[ "$agent" == *'name: EDGE_UPSTREAM, value: "sinete-custody-edge.custody.svc.cluster.local:7404"'* ]]
[[ "$agent" == *'name: grpc, port: 7411, targetPort: grpc'* ]]
[[ "$agent" == *'custody_rpc_only = true'* ]]
[[ "$agent" == *'applications = ["br/ecac"]'* ]]
[[ "$agent" == *'cidr: "192.0.2.40/32"'* ]]
printf '%s\n' "$agent" | ruby -ryaml -rjson -e 'puts JSON.generate(YAML.load_stream(STDIN.read))' \
    | python3 "$here/test-rendered-config.py" helm
check_login "$agent" vault 10 with cidr

# The login wiring: the rollback value, the pool value, optional Secrets unset, in-cluster provider.
check_login "$(render --values "$here/values.yaml" --set console.sessionSource=database)" database 10 with cidr
check_login "$(render --values "$here/values.yaml" --set vault.databaseMaxConnections=25)" vault 25 with cidr
check_login "$(render --values "$here/values.yaml" --set-string secrets.consoleOidcCa= --set-string secrets.consoleOidcClientSecret=)" vault 10 without cidr
check_login "$(render --values "$here/values.yaml" --values "$here/in-cluster-values.yaml")" vault 10 with selector private
check_login "$(render --values "$here/values.yaml" --set vault.oidcAllowPrivateAddresses=true)" vault 10 with cidr private

# The gateway switch: vault by default, console is the rollback, nothing else renders.
check_gateway "$(render --values "$here/values.yaml" --set gateway.loginUpstream=console)" console
check_gateway "$(render --values "$here/agent-values.yaml" --set gateway.loginUpstream=console)" console

for bad in gateway.loginUpstream=other gateway.loginUpstream= gateway.loginUpstream=Vault vault.oidcAllowPrivateAddresses=yes vault.oidcAllowPrivateAddresses=true console.sessionSource=file vault.databaseMaxConnections=0 vault.databaseMaxConnections=101; do
    if render --values "$here/values.yaml" --set-string "$bad" >/dev/null 2>&1; then
        printf 'Rendered with the invalid value %s.\n' "$bad" >&2
        exit 1
    fi
done

if render --values "$here/agent-values.yaml" --set-json 'networkPolicy.portalEgress=[]' >/dev/null 2>&1; then
    printf 'Agent deployment rendered without a portal egress policy.\n' >&2
    exit 1
fi

render --values "$here/agent-values.yaml" --set stage=migration >/dev/null
render --values "$here/agent-values.yaml" --set stage=policy \
    --set-string policy.operator=fixture --set-string policy.expectedRevision=0 >/dev/null

compose_config=$(
    SINETE_GATEWAY_CONFIG_DIR="$compose" \
    SINETE_CUSTODY_HOST=custody.example.test \
    SINETE_CUSTODY_BIND=127.0.0.1 \
    SINETE_CUSTODY_STATE=/run/test-custody \
    SINETE_CUSTODY_IMAGE=ghcr.io/ryro-hq/sinete:test-single-origin \
    SINETE_CUSTODY_KEK_ID=444c6932-b565-47f4-a76a-a2db1d2bee78 \
    SINETE_CUSTODY_PRIMARY_ORG=4028cea3-b801-438f-a454-92318fc4c58d \
    SINETE_CUSTODY_APPROVAL_QUORUM=2 \
    SINETE_CUSTODY_AGENT_APP_IDS='["br/ecac"]' \
        docker compose --env-file /dev/null -f "$compose/compose.yaml" -f "$compose/agent.compose.yaml" \
            config --format json
)
printf '%s\n' "$compose_config" | python3 "$here/test-rendered-config.py" compose

printf 'Custody Helm and Compose profiles render valid application configurations.\n'
