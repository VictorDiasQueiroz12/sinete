#!/usr/bin/env bash
set -euo pipefail

umask 077
lab_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_dir=$(cd -- "$lab_dir/../.." && pwd -P)
if [[ $(uname -s) == Darwin ]]; then
    default_state="$HOME/Library/Application Support/Ryro/Sinete/local-sso"
else
    default_state="${XDG_STATE_HOME:-$HOME/.local/state}/sinete/local-sso"
fi
state_dir=${SINETE_LOCAL_SSO_STATE:-$default_state}
state_dir=${state_dir%/}

password_file() {
    local name=$1
    local generate=$2
    local password confirmation
    if [[ $generate == true ]]; then
        openssl rand -hex 24 > "$staging/$name.password"
        return
    fi
    printf 'Choose a password for %s (12 characters minimum): ' "$name" >&2
    IFS= read -rs password
    printf '\nConfirm password for %s: ' "$name" >&2
    IFS= read -rs confirmation
    printf '\n' >&2
    if [[ $password != "$confirmation" || ${#password} -lt 12 ]]; then
        printf 'Passwords must match and have at least 12 characters.\n' >&2
        return 1
    fi
    printf '%s\n' "$password" > "$staging/$name.password"
}

leaf_certificate() {
    local name=$1
    local host=$2
    local san=$3
    cat > "$staging/leaf.cnf" <<EOF
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = $san
EOF
    openssl genrsa -out "$staging/$name.key" 2048
    openssl req -new -key "$staging/$name.key" -subj "/CN=$host" -out "$staging/leaf.csr"
    openssl x509 -req -sha256 -days 365 -in "$staging/leaf.csr" \
        -CA "$staging/ca.pem" -CAkey "$staging/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$staging/leaf.cnf" -extensions server -out "$staging/$name.pem"
}

create_ca() {
    local common_name=$1
    cat > "$staging/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
[dn]
[root]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
    openssl genrsa -out "$staging/ca.key" 2048
    openssl req -new -x509 -sha256 -days 365 -key "$staging/ca.key" \
        -config "$staging/ca.cnf" -extensions root -subj "/CN=$common_name" -out "$staging/ca.pem"
}

prepare_vault() (
    local destination=$1
    if [[ -f $destination/vault/config.toml ]]; then return; fi
    local staging vault_password vault_key_id
    staging=$(mktemp -d "$destination/.sinete-vault.XXXXXX")
    trap 'find "$staging" -depth -delete' EXIT
    create_ca 'Sinete Local Vault CA'
    leaf_certificate vault vault.localhost DNS:vault.localhost
    rm -- "$staging/ca.key" "$staging/ca.cnf" "$staging/leaf.cnf" "$staging/leaf.csr"
    openssl rand -out "$staging/wrapping.key" 32
    vault_password=$(openssl rand -hex 32)
    vault_key_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
    printf 'postgresql://sinete_vault_app:%s@postgres:5432/sinete\n' "$vault_password" > "$staging/db-url"
    cat > "$staging/setup.sql" <<EOF
DO \$vault_role\$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sinete_vault_app') THEN
        CREATE ROLE sinete_vault_app LOGIN PASSWORD '$vault_password';
    END IF;
END
\$vault_role\$;
GRANT sinete_vault TO sinete_vault_app;
GRANT CONNECT ON DATABASE sinete TO sinete_vault_app;
EOF
    cat > "$staging/config.toml" <<EOF
[vault]
listen = "0.0.0.0:7445"

[vault.custody]
disable_database_tls_for_local_dev = true
database_url_file = "/run/secrets/vault_db_url"
kek_path = "/run/secrets/vault_wrapping_key"
kek_id = "$vault_key_id"
cert_path = "/etc/sinete/vault.pem"
key_path = "/etc/sinete/vault.key"
console_origin = "https://console.localhost:7443"
public_origin = "https://vault.localhost:7445"
EOF
    chmod 0444 "$staging"/{ca.pem,vault.pem,vault.key,wrapping.key,db-url,setup.sql,config.toml}
    python3 - "$staging" "$destination/vault" <<'PY'
import os
import sys

os.rename(sys.argv[1], sys.argv[2])
PY
    trap - EXIT
)

prepare() {
    local generate=false
    case ${1:-} in
        '') ;;
        --generate-passwords) generate=true ;;
        *) usage; return 2 ;;
    esac
    if [[ $# -gt 1 || $state_dir != /* || $state_dir == "$repo_dir" || $state_dir == "$repo_dir/"* ]]; then
        printf 'Specify an absolute state path outside the repository.\n' >&2
        return 2
    fi
    if [[ -f $state_dir/.prepared ]]; then
        prepare_vault "$state_dir"
        mkdir -p -m 0755 "$state_dir/releases"
        printf 'Local SSO files are already prepared in %s\n' "$state_dir"
        return
    fi
    if [[ -e $state_dir || -L $state_dir ]]; then
        printf 'The state path exists without a completed preparation: %s\n' "$state_dir" >&2
        return 2
    fi
    if [[ $generate == false && ! -t 0 ]]; then
        printf 'Choose the lab passwords in a terminal or pass --generate-passwords.\n' >&2
        return 2
    fi

    local state_parent
    state_parent=$(dirname -- "$state_dir")
    mkdir -p -- "$state_parent"
    state_parent=$(cd -- "$state_parent" && pwd -P)
    if [[ $state_parent == "$repo_dir" || $state_parent == "$repo_dir/"* ]]; then
        printf 'The state directory must resolve outside the repository.\n' >&2
        return 2
    fi
    staging=$(mktemp -d "$state_parent/.sinete-local-sso.XXXXXX")
    trap 'find "$staging" -depth -delete' EXIT

    password_file keycloak-admin "$generate"
    password_file sinete-admin "$generate"
    password_file sinete-viewer "$generate"
    openssl rand -hex 32 > "$staging/postgres.password"
    local migrate_password console_password
    migrate_password=$(openssl rand -hex 32)
    console_password=$(openssl rand -hex 32)
    printf 'postgresql://sinete_install:%s@postgres:5432/sinete\n' "$migrate_password" > "$staging/migration-db-url"
    printf 'postgresql://sinete_app:%s@postgres:5432/sinete\n' "$console_password" > "$staging/console-db-url"
    cat > "$staging/postgres-init.sql" <<EOF
CREATE ROLE sinete_install LOGIN PASSWORD '$migrate_password';
CREATE ROLE sinete_app LOGIN PASSWORD '$console_password';
CREATE ROLE sinete_console NOLOGIN;
CREATE ROLE sinete_edge NOLOGIN;
CREATE ROLE sinete_vault NOLOGIN;
GRANT sinete_console TO sinete_app;
ALTER DATABASE sinete OWNER TO sinete_install;
REVOKE CONNECT ON DATABASE sinete FROM PUBLIC;
GRANT CONNECT ON DATABASE sinete TO sinete_app;
EOF

    python3 - "$lab_dir/realm.json" "$staging" <<'PY'
import json
import sys
from pathlib import Path

template, directory = map(Path, sys.argv[1:])
realm = json.loads(template.read_text(encoding="utf-8"))
for user in realm["users"]:
    password = (directory / (user["username"] + ".password")).read_text(encoding="utf-8").removesuffix("\n")
    user["credentials"] = [{"type": "password", "value": password, "temporary": False}]
(directory / "sinete-local-realm.json").write_text(json.dumps(realm), encoding="utf-8")
PY

    create_ca 'Sinete Local SSO CA'
    leaf_certificate console console.localhost DNS:console.localhost
    leaf_certificate keycloak localhost DNS:localhost,IP:127.0.0.1
    rm -- "$staging/ca.key" "$staging/ca.cnf" "$staging/leaf.cnf" "$staging/leaf.csr"

    # The state directory is private. Non-root containers read only the files
    # individually bind-mounted into them by Compose.
    chmod 0444 "$staging"/{ca.pem,console.pem,console.key,keycloak.pem,keycloak.key,postgres.password,keycloak-admin.password,postgres-init.sql,sinete-local-realm.json,migration-db-url,console-db-url}
    prepare_vault "$staging"
    mkdir -m 0755 "$staging/releases"
    touch "$staging/.prepared"
    # Keep a completed installation intact when another prepare runs concurrently.
    python3 - "$staging" "$state_dir" <<'PY'
import os
import sys

staging, state = sys.argv[1:]
os.rename(staging, state)
PY
    trap - EXIT
    printf 'Prepared local SSO in %s\n' "$state_dir"
}

require_state() {
    if [[ ! -f $state_dir/.prepared || ! -f $state_dir/vault/config.toml ]]; then
        printf 'Run %s prepare before starting the lab.\n' "$0" >&2
        exit 2
    fi
}

sync_releases() {
    python3 "$lab_dir/release_sync.py" "$state_dir/releases"
}

schedule_releases() {
    if [[ $(uname -s) != Darwin ]]; then
        printf 'The automatic lab schedule requires macOS.\n' >&2
        return 2
    fi
    local label=com.ryro.sinete.release-sync
    local domain="gui/$(id -u)"
    local agent_dir="$HOME/Library/LaunchAgents"
    local plist="$agent_dir/$label.plist"
    if [[ $1 == off ]]; then
        if launchctl print "$domain/$label" >/dev/null 2>&1; then
            launchctl bootout "$domain/$label"
        fi
        rm -f -- "$plist"
        return
    fi
    local gh_bin
    gh_bin=$(command -v gh) || { printf 'Install the GitHub CLI first.\n' >&2; return 1; }
    mkdir -p "$agent_dir"
    python3 - "$plist" "$label" "$lab_dir" "$state_dir" "$gh_bin" <<'PY'
import os
import pathlib
import plistlib
import sys
import tempfile

plist, label, lab, state, gh = sys.argv[1:]
config = {
    'Label': label,
    'ProgramArguments': [sys.executable, os.path.join(lab, 'release_sync.py'),
                         os.path.join(state, 'releases')],
    'StartInterval': 900,
    'RunAtLoad': True,
    'ProcessType': 'Background',
    'EnvironmentVariables': {'PATH': os.path.dirname(gh) + ':/usr/bin:/bin:/usr/sbin:/sbin',
                             'GH_PROMPT_DISABLED': '1', 'GH_NO_UPDATE_NOTIFIER': '1'},
    'StandardErrorPath': os.path.join(state, 'release-sync.log'),
}
with tempfile.NamedTemporaryFile(dir=pathlib.Path(plist).parent, delete=False) as out:
    plistlib.dump(config, out)
os.replace(out.name, plist)
PY
    if launchctl print "$domain/$label" >/dev/null 2>&1; then
        launchctl bootout "$domain/$label"
    fi
    launchctl enable "$domain/$label"
    launchctl bootstrap "$domain" "$plist"
}

certificate_pin() {
    openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER \
        | openssl dgst -sha256 -binary | openssl base64 -A
}

open_browser() {
    if [[ $(uname -s) != Darwin ]]; then
        printf 'Open https://console.localhost:7443 in a browser that trusts %s/ca.pem and %s/vault/ca.pem.\n' "$state_dir" "$state_dir"
        return 2
    fi
    local console_pin keycloak_pin vault_pin
    console_pin=$(certificate_pin "$state_dir/console.pem")
    keycloak_pin=$(certificate_pin "$state_dir/keycloak.pem")
    vault_pin=$(certificate_pin "$state_dir/vault/vault.pem")
    open -na 'Google Chrome' --args --user-data-dir="$state_dir/chrome-profile-vault" \
        --no-first-run --no-default-browser-check \
        --ignore-certificate-errors-spki-list="$console_pin,$keycloak_pin,$vault_pin" \
        https://console.localhost:7443
}

usage() {
    printf 'Usage: %s {prepare [--generate-passwords]|sync-releases|schedule-releases|unschedule-releases|compose [args...]|browser|path}\n' "$0" >&2
}

case ${1:-} in
    prepare) shift; prepare "$@" ;;
    sync-releases) require_state; sync_releases ;;
    schedule-releases) require_state; schedule_releases on ;;
    unschedule-releases) schedule_releases off ;;
    compose)
        shift
        require_state
        export SINETE_LOCAL_SSO_STATE="$state_dir"
        if [[ ${1:-} == up ]]; then
            mkdir -p -m 0755 "$state_dir/releases"
            if ! sync_releases; then
                printf 'GitHub Releases sync failed. Keeping the previous catalog if available.\n' >&2
            fi
        fi
        exec docker compose -f "$lab_dir/compose.yaml" "$@"
        ;;
    browser) require_state; open_browser ;;
    path) printf '%s\n' "$state_dir" ;;
    *) usage; exit 2 ;;
esac
