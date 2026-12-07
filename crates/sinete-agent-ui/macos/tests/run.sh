#!/bin/bash
set -euo pipefail
umask 077

archive=${1:?Provide the macOS preview ZIP}
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
work=$(mktemp -d /tmp/sinete-ctk.XXXXXX)
app="$work/Sinete Preview.app"
extension="$app/Contents/PlugIns/SineteToken.appex"
host="$app/Contents/MacOS/SinetePreview"
id=com.ryro.sinete.preview.token
cleanup() {
    if [[ -x $host ]]; then
        "$host" --ctk-host remove ctk-ci || true
        /usr/bin/pluginkit -r "$extension" || true
    fi
    /bin/rm -rf -- "$work"
}
trap cleanup EXIT

/usr/bin/ditto -x -k "$archive" "$work"
/usr/bin/xcrun swiftc -O "$here/Probe.swift" -o "$work/probe"
openssl="$(brew --prefix openssl@3)/bin/openssl"
(
    cd "$work"
    "$openssl" req -x509 -newkey rsa:2048 -noenc -keyout root.key -out root.pem -days 2 \
        -subj '/CN=Sinete CI Root' -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign'
    "$openssl" req -new -newkey rsa:2048 -noenc -keyout intermediate.key -out intermediate.csr \
        -subj '/CN=Sinete CI Intermediate'
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > intermediate.ext
    "$openssl" x509 -req -in intermediate.csr -CA root.pem -CAkey root.key -CAcreateserial \
        -out intermediate.pem -days 2 -extfile intermediate.ext
    "$openssl" req -new -newkey rsa:2048 -noenc -keyout leaf.key -out leaf.csr -subj '/CN=Sinete CI Leaf'
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > leaf.ext
    "$openssl" x509 -req -in leaf.csr -CA intermediate.pem -CAkey intermediate.key -CAcreateserial \
        -out leaf.pem -days 2 -extfile leaf.ext
    for certificate in leaf intermediate root; do
        "$openssl" x509 -in "$certificate.pem" -outform DER -out "$certificate.der"
    done
)

group=$(/usr/libexec/PlistBuddy -c 'Print :SineteAppGroup' "$app/Contents/Info.plist")
mkdir -p "$HOME/Library/Group Containers/$group"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"
/usr/bin/pluginkit -a "$extension"
/usr/bin/pluginkit -e use -i "$id"
/usr/bin/open -n -a "$app" --args --ctk-host location
/usr/bin/pluginkit -mAvvv -p com.apple.ctk-tokens | /usr/bin/grep -F "$id"
export SINETE_CTK_FIXTURE="$work" SINETE_CTK_HOST="$host" SINETE_CTK_OPENSSL="$openssl"
cargo test --locked -p sinete-agent --test macos_token \
    ctk_registers_signs_six_schemes_and_removes_identity_on_sign_out -- --ignored --nocapture
