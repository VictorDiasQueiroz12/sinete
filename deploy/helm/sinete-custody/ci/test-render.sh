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

# check_gateway <rendered manifests>
check_gateway() {
    printf '%s\n' "$1" | yaml_to_json | python3 "$here/test-rendered-config.py" gateway "$here/../files/default.conf.template" "$compose/default.conf.template"
}

# check_login <rendered manifests> <max connections> <with|without> <cidr|selector>
check_login() {
    printf '%s\n' "$1" | yaml_to_json | python3 "$here/test-rendered-config.py" login "${@:2}"
}

# check_policy <rendered manifests> [with-ca] [private]
check_policy() {
    printf '%s\n' "$1" | yaml_to_json | python3 "$here/test-rendered-config.py" policy "${@:2}"
}

base=$(render --values "$here/values.yaml")
[[ "$base" == *'name: EDGE_UPSTREAM, value: "127.0.0.1:1"'* ]]
[[ "$base" != *'name: sinete-custody-edge'* ]]
[[ "$base" != *'custody_rpc_only = true'* ]]
check_login "$base" 10 with cidr
check_gateway "$base"

agent=$(render --values "$here/agent-values.yaml")
[[ "$agent" == *'name: sinete-custody-edge'* ]]
[[ "$agent" == *'name: EDGE_UPSTREAM, value: "sinete-custody-edge.custody.svc.cluster.local:7404"'* ]]
[[ "$agent" == *'name: grpc, port: 7411, targetPort: grpc'* ]]
[[ "$agent" == *'custody_rpc_only = true'* ]]
[[ "$agent" == *'applications = ["br/ecac"]'* ]]
[[ "$agent" == *'cidr: "192.0.2.40/32"'* ]]
printf '%s\n' "$agent" | ruby -ryaml -rjson -e 'puts JSON.generate(YAML.load_stream(STDIN.read))' \
    | python3 "$here/test-rendered-config.py" helm
check_login "$agent" 10 with cidr

# The login wiring: the Console replicas, the pool value, optional Secrets unset,
# in-cluster provider.
check_login "$(render --values "$here/values.yaml" --kube-version 1.34.3 --set console.replicas=3)" 10 with cidr replicas=3 drain
check_login "$(render --values "$here/values.yaml" --kube-version 1.29.0 --set console.replicas=3)" 10 with cidr replicas=3
check_login "$(render --values "$here/values.yaml" --set vault.databaseMaxConnections=25)" 25 with cidr
check_login "$(render --values "$here/values.yaml" --set-string secrets.oidcCa= --set-string secrets.oidcClientSecret=)" 10 without cidr
check_login "$(render --values "$here/values.yaml" --values "$here/in-cluster-values.yaml")" 10 with selector private
check_login "$(render --values "$here/values.yaml" --set unsafe.privateIdpAddresses=true)" 10 with cidr private

check_gateway "$agent"

# values.schema.json refuses every value the chart does not have, in every stage:
# one unknown value at the top level and one inside a table. The failure names the
# value (its parent and its name, as the schema reports them).
for removed in publicHostt=x vault.replicaz=2 agent.organization=old; do
    for stage in runtime migration bootstrap policy; do
        if message=$(render --values "$here/values.yaml" --set stage="$stage" \
            --set-string policy.operator=fixture --set-string policy.expectedRevision=0 \
            --set-string policy.initialAdminSubject=fixture-subject \
            --set-string "$removed" 2>&1); then
            printf 'Rendered the %s stage with the unknown value %s.\n' "$stage" "$removed" >&2
            exit 1
        fi
        key=${removed%%=*}
        if [[ "$message" != *"${key##*.}"* ]]; then
            printf 'The failure for %s does not name the value.\n' "$removed" >&2
            exit 1
        fi
        if [[ "$key" == *.* && "$message" != *"${key%%.*}"* ]]; then
            printf 'The failure for %s does not name the table.\n' "$removed" >&2
            exit 1
        fi
    done
done

# publicHost is a lowercase DNS host name: no port (the origin is always on 443),
# no uppercase, no bare label, no address.
for bad in unsafe.privateIdpAddresses=yes unsafe.privateIdpAddresses=true vault.databaseMaxConnections=0 vault.databaseMaxConnections=101 \
    publicHost=custody.example.test:8443 publicHost=Custody.example.test publicHost=localhost publicHost=203.0.113.7; do
    if render --values "$here/values.yaml" --set-string "$bad" >/dev/null 2>&1; then
        printf 'Rendered with the invalid value %s.\n' "$bad" >&2
        exit 1
    fi
done

# Replicas may be 0, and a resource quantity is a string or a number under any resource name.
render --values "$here/values.yaml" --set console.replicas=0 >/dev/null
render --values "$here/values.yaml" \
    --set-json 'vault.resources={"requests":{"cpu":0.5,"memory":"128Mi","ephemeral-storage":"1Gi"},"limits":{"memory":536870912}}' >/dev/null

if render --values "$here/agent-values.yaml" --set-json 'networkPolicy.portalEgress=[]' >/dev/null 2>&1; then
    printf 'Agent deployment rendered without a portal egress policy.\n' >&2
    exit 1
fi

render --values "$here/agent-values.yaml" --set stage=migration >/dev/null
policy_job=$(render --values "$here/agent-values.yaml" --set stage=policy \
    --set-string policy.operator=fixture --set-string policy.expectedRevision=0)
check_policy "$policy_job" with-ca
check_policy "$(render --values "$here/agent-values.yaml" --set stage=policy --set unsafe.privateIdpAddresses=true \
    --set-string policy.operator=fixture --set-string policy.expectedRevision=0)" with-ca private
check_policy "$(render --values "$here/agent-values.yaml" --set stage=policy --set-string secrets.oidcCa= \
    --set-string policy.operator=fixture --set-string policy.expectedRevision=0)"
bootstrap_job=$(render --values "$here/agent-values.yaml" --set stage=bootstrap \
    --set-string policy.operator=fixture --set-string policy.initialAdminSubject=fixture-subject)
check_policy "$bootstrap_job" with-ca bootstrap
# No environment variable of the application carries a path or a switch.
[[ "$base$agent$policy_job$bootstrap_job" != *'name: SINETE_'* ]]

compose_config=$(
    SINETE_GATEWAY_CONFIG_DIR="$compose" \
    SINETE_CUSTODY_HOST=custody.example.test \
    SINETE_CUSTODY_BIND=127.0.0.1 \
    SINETE_CUSTODY_STATE=/run/test-custody \
    SINETE_CUSTODY_IMAGE=ghcr.io/ryro-hq/sinete:test-single-origin \
    SINETE_CUSTODY_KEK_ID=444c6932-b565-47f4-a76a-a2db1d2bee78 \
    SINETE_CUSTODY_APPROVAL_QUORUM=2 \
    SINETE_CUSTODY_PORTAL_URL=https://portal.custody.example.test/ \
    SINETE_CUSTODY_AGENT_APP_IDS='["br/ecac"]' \
        docker compose --env-file /dev/null -f "$compose/compose.yaml" -f "$compose/agent.compose.yaml" \
            config --format json
)
printf '%s\n' "$compose_config" | python3 "$here/test-rendered-config.py" compose \
    "$compose/README.md" "$here/../../../../docs/self-hosted-bootstrap.md"

printf 'Custody Helm and Compose profiles render valid application configurations.\n'
