#!/usr/bin/env bash
set -euo pipefail
umask 077

gateway_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
lab_dir=$(cd -- "$gateway_dir/../local-sso" && pwd -P)
state=$(bash "$lab_dir/lab.sh" path)
destination=$state/custody-gateway
if [[ ! -f $state/.prepared || ! -f $state/vault/config.toml ]]; then
    printf 'Prepare the local SSO lab first.\n' >&2
    exit 2
fi
if [[ -d $destination ]]; then
    printf 'Gateway files are already prepared in %s\n' "$destination"
    exit 0
fi

staging=$(mktemp -d "$state/.sinete-custody-gateway.XXXXXX")
trap 'find "$staging" -depth -delete' EXIT
mkdir -m 0755 "$staging/gateway" "$staging/console"

make_ca() {
    local name=$1 common_name=$2
    openssl genrsa -out "$staging/$name.key" 2048
    openssl req -new -x509 -sha256 -days 365 \
        -key "$staging/$name.key" -subj "/CN=$common_name" \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -out "$staging/$name.crt"
}

make_leaf() {
    local ca=$1 leaf=$2 host=$3 usage=$4
    cat > "$staging/leaf.cnf" <<CONFIG
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=$usage
subjectAltName=DNS:$host
CONFIG
    openssl genrsa -out "$staging/$leaf.key" 2048
    openssl req -new -key "$staging/$leaf.key" -subj "/CN=$host" -out "$staging/leaf.csr"
    openssl x509 -req -sha256 -days 365 -in "$staging/leaf.csr" \
        -CA "$staging/$ca.crt" -CAkey "$staging/$ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$staging/leaf.cnf" -extensions leaf -out "$staging/$leaf.crt"
}

make_ca public-ca 'Sinete Local Custody Public CA'
make_leaf public-ca gateway/public console.localhost serverAuth
make_ca client-ca 'Sinete Local Custody Client CA'
make_leaf client-ca gateway/vault-client sinete-custody-gateway clientAuth
make_leaf client-ca console/client sinete-custody-console clientAuth
rm -- "$staging"/{public-ca.key,client-ca.key,leaf.cnf,leaf.csr}
cp -- "$state/ca.pem" "$staging/gateway/console-ca.crt"
cp -- "$state/vault/ca.pem" "$staging/gateway/vault-ca.crt"

python3 - "$state/vault/config.toml" "$staging/vault.toml" <<'PY'
import sys
from pathlib import Path

source, target = map(Path, sys.argv[1:])
legacy = source.read_text(encoding="utf-8")
old = 'public_origin = "https://vault.localhost:7445"'
if legacy.count(old) != 1 or "gateway_client_ca" in legacy:
    sys.exit("The Vault configuration is not a standard local SSO lab configuration.")
target.write_text(
    legacy.replace(old, 'public_origin = "https://console.localhost:7443"\n'
                        'gateway_client_ca = "/etc/sinete/vault-client-ca.crt"'),
    encoding="utf-8",
)
PY

# The host state directory is private; individual containers read only their mounts.
chmod a=r "$staging/gateway/"* "$staging/console/"* "$staging/"*.crt "$staging/vault.toml"
python3 - "$staging" "$destination" <<'PY'
import os
import sys

os.rename(sys.argv[1], sys.argv[2])
PY
trap - EXIT
printf 'Prepared gateway files in %s\n' "$destination"
