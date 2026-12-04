#!/bin/bash
# Bundle an existing native arm64 preview build with the tray feature disabled.

set -euo pipefail
umask 077

if [[ $# -ne 2 || $(/usr/bin/uname -s) != Darwin || $(/usr/bin/uname -m) != arm64 ]]; then
    printf 'On a Mac with Apple Silicon, run %s <binary-directory> <output-directory>.\n' "$0" >&2
    exit 2
fi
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
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources/Licenses"
/usr/bin/install -m 0755 "$script_dir/launch.sh" "$bundle/Contents/MacOS/SinetePreview"
/usr/bin/install -m 0755 "$bin_dir/sinete-agent" "$bin_dir/sinete-agent-ui" "$bundle/Contents/MacOS/"
/usr/bin/install -m 0644 "$repo_dir/crates/sinete-agent/README.md" "$bundle/Contents/Resources/"
/usr/bin/install -m 0644 "$repo_dir/LICENSES/Apache-2.0.txt" "$bundle/Contents/Resources/Licenses/"
/usr/bin/install -m 0644 "$repo_dir/crates/sinete-agent-ui/fonts/OFL.txt" "$bundle/Contents/Resources/Licenses/Geist-OFL.txt"
cat > "$bundle/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.ryro.sinete.preview</string>
  <key>CFBundleName</key><string>Sinete Preview</string>
  <key>CFBundleDisplayName</key><string>Sinete Preview</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>SinetePreview</string>
  <key>CFBundleShortVersionString</key><string>0.0.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleIconFile</key><string>Sinete.icns</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
</dict>
</plist>
PLIST
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $bundle_version" "$bundle/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $bundle_version" "$bundle/Contents/Info.plist"

mkdir "$stage/Sinete.iconset"
for size in 16 32 128 256 512; do
    /usr/bin/sips -z "$size" "$size" "$repo_dir/assets/brand/png/sinete-icon-256.png" \
        --out "$stage/Sinete.iconset/icon_${size}x${size}.png" >/dev/null
    doubled=$((size * 2))
    /usr/bin/sips -z "$doubled" "$doubled" "$repo_dir/assets/brand/png/sinete-icon-256.png" \
        --out "$stage/Sinete.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$stage/Sinete.iconset" -o "$bundle/Contents/Resources/Sinete.icns"

/usr/bin/plutil -lint "$bundle/Contents/Info.plist" >/dev/null
/usr/bin/codesign --verify --strict "$bundle/Contents/MacOS/sinete-agent"
/usr/bin/codesign --verify --strict "$bundle/Contents/MacOS/sinete-agent-ui"
/usr/bin/ditto -c -k --keepParent "$bundle" "$stage/$archive_name"
chmod 0444 "$stage/$archive_name"
/bin/ln "$stage/$archive_name" "$output_dir/$archive_name"
(cd -- "$output_dir" && /usr/bin/shasum -a 256 "$archive_name")
