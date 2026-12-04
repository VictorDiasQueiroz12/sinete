#!/usr/bin/env bash
set -euo pipefail

helm_bin=${1:-helm}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
chart="$here/.."
compose="$here/../../../custody-gateway"

render() {
    "$helm_bin" template sinete "$chart" --namespace custody "$@"
}

base=$(render --values "$here/values.yaml")
[[ "$base" == *'name: EDGE_UPSTREAM, value: "127.0.0.1:1"'* ]]
[[ "$base" != *'name: sinete-custody-edge'* ]]
[[ "$base" != *'custody_rpc_only = true'* ]]

agent=$(render --values "$here/agent-values.yaml")
[[ "$agent" == *'name: sinete-custody-edge'* ]]
[[ "$agent" == *'name: EDGE_UPSTREAM, value: "sinete-custody-edge.custody.svc.cluster.local:7404"'* ]]
[[ "$agent" == *'name: grpc, port: 7411, targetPort: grpc'* ]]
[[ "$agent" == *'custody_rpc_only = true'* ]]
[[ "$agent" == *'applications = ["br/ecac"]'* ]]
[[ "$agent" == *'cidr: "192.0.2.40/32"'* ]]
printf '%s\n' "$agent" | ruby -ryaml -rjson -e 'puts JSON.generate(YAML.load_stream(STDIN.read))' \
    | python3 "$here/test-rendered-config.py" helm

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
