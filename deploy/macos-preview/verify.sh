#!/bin/bash

set -euo pipefail

archive=${1:?Provide the macOS preview ZIP}
scratch=$(/usr/bin/mktemp -d /tmp/sinete-mac-package.XXXXXX)
agent_pid=
cleanup() {
    if [[ -n $agent_pid ]]; then
        kill "$agent_pid" 2>/dev/null || true
        wait "$agent_pid" 2>/dev/null || true
    fi
    /bin/rm -rf -- "$scratch"
}
trap cleanup EXIT

/usr/bin/ditto -x -k "$archive" "$scratch"
bundle="$scratch/Sinete Preview.app/Contents"
[[ $(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$bundle/Info.plist") == SinetePreview ]]
test -x "$bundle/MacOS/SinetePreview"
/bin/bash -n "$bundle/MacOS/SinetePreview"
for executable in sinete-agent sinete-agent-ui; do
    binary="$bundle/MacOS/$executable"
    [[ $(/usr/bin/lipo -archs "$binary") == arm64 ]]
    /usr/bin/codesign --verify --strict "$binary"
done

runtime="$scratch/runtime"
mkdir -m 0700 "$runtime"
TMPDIR="$runtime" "$bundle/MacOS/sinete-agent" --demo &
agent_pid=$!
for ((attempt = 0; attempt < 100; attempt++)); do
    if [[ -S "$runtime/sinete-demo/agent.sock" ]]; then
        exit 0
    fi
    kill -0 "$agent_pid"
    sleep 0.05
done
printf 'The packaged agent did not create its demo socket.\n' >&2
exit 1
