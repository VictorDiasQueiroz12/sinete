#!/bin/bash
# Bundle an existing native arm64 preview build with the tray feature disabled.

set -euo pipefail
umask 077

if [[ $# -ne 3 || $(/usr/bin/uname -s) != Darwin || $(/usr/bin/uname -m) != arm64 ||
      ( $1 != --ad-hoc-development && $1 != --developer-id ) ]]; then
    printf 'On a Mac with Apple Silicon, run %s [--ad-hoc-development | --developer-id] <binary-directory> <output-directory>.\n' "$0" >&2
    exit 2
fi
mode=$1
shift
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_dir=$(cd -- "$script_dir/../.." && pwd -P)
bin_dir=$(cd -- "$1" && pwd -P)
output_dir=$(cd -- "$2" && pwd -P)
archive_name=sinete-macos-arm64-preview.zip
workspace_version=$(/usr/bin/sed -n '/^\[workspace\.package\]$/,/^\[/s/^version = "\([^"]*\)"$/\1/p' "$repo_dir/Cargo.toml")
if [[ ! $workspace_version =~ ^([0-9]+\.[0-9]+\.[0-9]+)([-+][A-Za-z0-9.+-]+)?$ ]]; then
    printf 'The workspace must declare a version such as 1.2.3 or 1.2.3-rc.1.\n' >&2
    exit 2
fi
bundle_version=${BASH_REMATCH[1]}
if [[ -e "$output_dir/$archive_name" || -L "$output_dir/$archive_name" ]]; then
    printf '%s already exists. Choose a different output directory.\n' "$archive_name" >&2
    exit 2
fi
for executable in sinete-agent sinete-agent-ui; do
    if [[ ! -f "$bin_dir/$executable" || $(/usr/bin/lipo -archs "$bin_dir/$executable") != arm64 ]]; then
        printf '%s must be an arm64 Mach-O executable.\n' "$executable" >&2
        exit 2
    fi
done

stage=$(/usr/bin/mktemp -d "$output_dir/.sinete-macos-preview.XXXXXX")
trap '/bin/rm -rf -- "$stage"' EXIT
bundle="$stage/Sinete Preview.app"
token="$bundle/Contents/PlugIns/SineteToken.appex"
source_dir="$repo_dir/crates/sinete-agent-ui/macos"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources/Licenses" "$token/Contents/MacOS"
/usr/bin/install -m 0644 "$script_dir/launch.sh" "$bundle/Contents/Resources/launch.sh"
/usr/bin/install -m 0755 "$bin_dir/sinete-agent" "$bin_dir/sinete-agent-ui" "$bundle/Contents/MacOS/"
/usr/bin/install -m 0644 "$repo_dir/crates/sinete-agent/README.md" "$bundle/Contents/Resources/"
/usr/bin/install -m 0644 "$repo_dir/LICENSES/Apache-2.0.txt" "$bundle/Contents/Resources/Licenses/"
/usr/bin/install -m 0644 "$repo_dir/crates/sinete-agent-ui/fonts/OFL.txt" "$bundle/Contents/Resources/Licenses/Geist-OFL.txt"
/bin/cp "$source_dir/App-Info.plist" "$bundle/Contents/Info.plist"
/bin/cp "$source_dir/Token-Info.plist" "$token/Contents/Info.plist"
for plist in "$bundle/Contents/Info.plist" "$token/Contents/Info.plist"; do
    /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $bundle_version" "$plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleVersion $bundle_version" "$plist"
done

/usr/bin/xcrun swiftc -O -target arm64-apple-macos13.0 -parse-as-library \
    "$source_dir/Host.swift" -o "$bundle/Contents/MacOS/SinetePreview"
/usr/bin/xcrun swiftc -O -target arm64-apple-macos13.0 -parse-as-library \
    -module-name SineteToken -application-extension -Xlinker -e -Xlinker _NSExtensionMain \
    "$source_dir/Broker.swift" "$source_dir/Extension.swift" -o "$token/Contents/MacOS/SineteToken"

mkdir "$stage/Sinete.iconset"
for size in 16 32 128 256 512; do
    /usr/bin/sips -z "$size" "$size" "$repo_dir/assets/brand/png/sinete-icon-256.png" \
        --out "$stage/Sinete.iconset/icon_${size}x${size}.png" >/dev/null
    doubled=$((size * 2))
    /usr/bin/sips -z "$doubled" "$doubled" "$repo_dir/assets/brand/png/sinete-icon-256.png" \
        --out "$stage/Sinete.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$stage/Sinete.iconset" -o "$bundle/Contents/Resources/Sinete.icns"

# Release jobs require the complete credential set.
secrets=(APPLE_TEAM_ID APPLE_DEVELOPER_ID_APPLICATION_P12_BASE64
    APPLE_DEVELOPER_ID_APPLICATION_P12_PASSWORD APPLE_NOTARY_KEY_ID
    APPLE_NOTARY_ISSUER_ID APPLE_NOTARY_KEY_P8_BASE64 APPLE_KEYCHAIN_PASSWORD)
available=0
for name in "${secrets[@]}"; do
    if [[ -n ${!name:-} ]]; then available=$((available + 1)); fi
done
identity=-
group=group.ryro.sinete
options=(--timestamp=none)
keychain=
cleanup() {
    if [[ -n $keychain ]]; then /usr/bin/security delete-keychain "$keychain" || true; fi
    /bin/rm -rf -- "$stage"
}
trap cleanup EXIT
if [[ $mode == --developer-id ]]; then
    if [[ $available -ne ${#secrets[@]} || ! $APPLE_TEAM_ID =~ ^[A-Z0-9]{10}$ ]]; then
        printf 'The Developer ID and notarization credentials must be configured together.\n' >&2
        exit 2
    fi
    group="$APPLE_TEAM_ID.ryro.sinete"
    keychain="$stage/release.keychain-db"
    printf '%s' "$APPLE_DEVELOPER_ID_APPLICATION_P12_BASE64" | /usr/bin/base64 -D > "$stage/application.p12"
    printf '%s' "$APPLE_NOTARY_KEY_P8_BASE64" | /usr/bin/base64 -D > "$stage/notary.p8"
    /usr/bin/security create-keychain -p "$APPLE_KEYCHAIN_PASSWORD" "$keychain"
    /usr/bin/security unlock-keychain -p "$APPLE_KEYCHAIN_PASSWORD" "$keychain"
    /usr/bin/security import "$stage/application.p12" -k "$keychain" -f pkcs12 \
        -P "$APPLE_DEVELOPER_ID_APPLICATION_P12_PASSWORD" -T /usr/bin/codesign
    /usr/bin/security set-key-partition-list -S apple-tool:,apple: -s -k "$APPLE_KEYCHAIN_PASSWORD" "$keychain" >/dev/null
    identity=$(/usr/bin/security find-identity -v -p codesigning "$keychain" | \
        /usr/bin/awk -v team="$APPLE_TEAM_ID" '/Developer ID Application:/ && index($0, "(" team ")") { print $2 }')
    if [[ ! $identity =~ ^[[:xdigit:]]{40}$ ]]; then
        printf 'Expected one Developer ID Application identity for the configured team.\n' >&2
        exit 2
    fi
    options=(--keychain "$keychain" --timestamp --options runtime)
else
    if [[ $available -ne 0 ]]; then
        printf 'Apple signing credentials supplied with the ad hoc development mode.\n' >&2
        exit 2
    fi
    /usr/libexec/PlistBuddy -c 'Set :SineteAdHocDevelopment true' "$bundle/Contents/Info.plist"
fi

for plist in "$bundle/Contents/Info.plist" "$token/Contents/Info.plist"; do
    /usr/libexec/PlistBuddy -c "Set :SineteAppGroup $group" "$plist"
    /usr/bin/plutil -lint "$plist" >/dev/null
done
for name in App Token; do
    /bin/cp "$source_dir/$name.entitlements" "$stage/$name.entitlements"
    /usr/libexec/PlistBuddy -c "Set :com.apple.security.application-groups:0 $group" "$stage/$name.entitlements"
done
for executable in sinete-agent sinete-agent-ui; do
    /usr/bin/codesign --force --sign "$identity" "${options[@]}" "$bundle/Contents/MacOS/$executable"
done
/usr/bin/codesign --force --sign "$identity" "${options[@]}" --entitlements "$stage/Token.entitlements" "$token"
/usr/bin/codesign --force --sign "$identity" "${options[@]}" --entitlements "$stage/App.entitlements" "$bundle"
/usr/bin/codesign --verify --deep --strict "$bundle"

if [[ $identity != - ]]; then
    /usr/bin/ditto -c -k --keepParent "$bundle" "$stage/notarization.zip"
    /usr/bin/xcrun notarytool submit "$stage/notarization.zip" --wait --timeout 20m \
        --key "$stage/notary.p8" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID"
    /usr/bin/xcrun stapler staple "$bundle"
fi

/usr/bin/ditto -c -k --keepParent "$bundle" "$stage/$archive_name"
chmod 0444 "$stage/$archive_name"
/bin/ln "$stage/$archive_name" "$output_dir/$archive_name"
(cd -- "$output_dir" && /usr/bin/shasum -a 256 "$archive_name")
