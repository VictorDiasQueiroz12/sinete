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
app="$scratch/Sinete Preview.app"
bundle="$app/Contents"
token="$bundle/PlugIns/SineteToken.appex"
/usr/bin/codesign --verify --deep --strict "$app"
/bin/bash -n "$bundle/Resources/launch.sh"
for binary in "$bundle"/MacOS/{SinetePreview,sinete-agent,sinete-agent-ui} "$token/Contents/MacOS/SineteToken"; do
    [[ $(/usr/bin/lipo -archs "$binary") == arm64 ]]
    /usr/bin/codesign --verify --strict "$binary"
done
/usr/bin/codesign -d --entitlements - --xml "$app" > "$scratch/app.entitlements"
/usr/bin/codesign -d --entitlements - --xml "$token" > "$scratch/token.entitlements"
team=$(/usr/bin/codesign -dv "$app" 2>&1 | /usr/bin/sed -n 's/^TeamIdentifier=//p')
token_team=$(/usr/bin/codesign -dv "$token" 2>&1 | /usr/bin/sed -n 's/^TeamIdentifier=//p')
[[ -n $team && $team == "$token_team" ]]
/usr/bin/python3 - "$bundle" "$token" "$scratch" "$team" <<'PYVERIFY'
import pathlib
import plistlib
import sys

bundle, token, scratch = map(pathlib.Path, sys.argv[1:4])
team = sys.argv[4]
load = lambda path: plistlib.loads(path.read_bytes())
app_info = load(bundle / "Info.plist")
token_info = load(token / "Contents/Info.plist")
assert app_info["CFBundleExecutable"] == "SinetePreview"
assert app_info["SineteAdHocDevelopment"] is (team == "not set")
assert token_info["CFBundleIdentifier"] == app_info["CFBundleIdentifier"] + ".token"
extension = token_info["NSExtension"]
assert extension["NSExtensionPointIdentifier"] == "com.apple.ctk-tokens"
assert "NSExtensionPrincipalClass" not in extension
assert extension["NSExtensionAttributes"] == {
    "com.apple.ctk.class-id": token_info["CFBundleIdentifier"],
    "com.apple.ctk.driver-class": "SineteToken.TokenDriver",
}
group = ("group" if team == "not set" else team) + ".ryro.sinete"
assert app_info["SineteAppGroup"] == token_info["SineteAppGroup"] == group
expected = {"com.apple.security.application-groups": [group]}
assert load(scratch / "app.entitlements") == expected
assert load(scratch / "token.entitlements") == {**expected, "com.apple.security.app-sandbox": True}
PYVERIFY
if [[ $team != 'not set' ]]; then
    /usr/bin/xcrun stapler validate "$app"
fi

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
