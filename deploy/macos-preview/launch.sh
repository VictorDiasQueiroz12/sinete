#!/bin/bash

set -eu
umask 077

bundle_bin=$(cd -- "$(dirname -- "$0")" && pwd -P)
parent_runtime=${TMPDIR:-$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)}
case "$parent_runtime" in
    /*) ;;
    *) printf 'Sinete Preview needs a per-user temporary directory.\n' >&2; exit 1 ;;
esac

TMPDIR=$(/usr/bin/mktemp -d "${parent_runtime%/}/st.XXXXXX")
export TMPDIR
socket="$TMPDIR/sinete-demo/agent.sock"
agent_pid=
ui_pid=

cleanup() {
    if [[ -n "$ui_pid" ]]; then
        kill "$ui_pid" 2>/dev/null || true
        wait "$ui_pid" 2>/dev/null || true
    fi
    if [[ -n "$agent_pid" ]]; then
        kill "$agent_pid" 2>/dev/null || true
        wait "$agent_pid" 2>/dev/null || true
    fi
    /bin/rm -f -- "$socket"
    /bin/rmdir -- "$TMPDIR/sinete-demo" "$TMPDIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

"$bundle_bin/sinete-agent" --demo &
agent_pid=$!
for ((attempt = 0; attempt < 100; attempt++)); do
    if [[ -S "$socket" ]]; then break; fi
    if ! kill -0 "$agent_pid" 2>/dev/null; then break; fi
    /bin/sleep 0.05
done
if [[ ! -S "$socket" ]]; then
    printf 'Sinete Preview could not start its local demo service.\n' >&2
    exit 1
fi

"$bundle_bin/sinete-agent-ui" --demo &
ui_pid=$!
status=0
wait "$ui_pid" || status=$?
ui_pid=
exit "$status"
