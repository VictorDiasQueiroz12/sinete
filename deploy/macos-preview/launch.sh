#!/bin/bash
# Sinete Preview launcher (called by the bundle executable). The real device flow is
# the default; the demonstration is chosen explicitly, by the first argument
# or SINETE_PREVIEW_MODE:
#
#   SinetePreview [--real] [APP ARGS]     real device flow (also when nothing is
#                                         chosen): only the app, which runs the
#                                         agent engine itself. The person types
#                                         the address of their Sinete in it;
#                                         APP ARGS go to the app, for example
#                                         --data-dir FOLDER
#   SinetePreview --demo                  demonstration: demo service + app
#                                         with simulated data
#   SINETE_PREVIEW_MODE=demo|real         the same, for `open --env`
#
# When both are given they must agree.

set -eu
umask 077

bundle_bin=$(cd -- "$(dirname -- "$0")/../MacOS" && pwd -P)

# Older Finder versions add a process serial number argument.
args=()
for arg in "$@"; do
    case "$arg" in
        -psn_*) ;;
        *) args+=("$arg") ;;
    esac
done
set -- ${args[@]+"${args[@]}"}

mode=${SINETE_PREVIEW_MODE:-}
case "$mode" in
    '' | demo | real) ;;
    *) printf 'SINETE_PREVIEW_MODE must be demo or real.\n' >&2; exit 2 ;;
esac
case "${1:-}" in
    --demo | --real)
        if [[ -n "$mode" && "$mode" != "${1#--}" ]]; then
            printf 'The argument %s and SINETE_PREVIEW_MODE=%s disagree.\n' "$1" "$mode" >&2
            exit 2
        fi
        mode=${1#--}
        shift
        ;;
esac
mode=${mode:-real}

if [[ "$mode" == real ]]; then
    # The app keeps what it learns in the per-user data folder (or
    # --data-dir) and runs the agent engine in its own process. No demo
    # service and no demo socket.
    exec "$bundle_bin/sinete-agent-ui" "$@"
fi
if [[ $# -ne 0 ]]; then
    printf 'The demonstration takes no other arguments.\n' >&2
    exit 2
fi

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
