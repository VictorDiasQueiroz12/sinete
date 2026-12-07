#!/usr/bin/env bash
# Spike S0 (plan 0006), first half: how far a CTK persistent token gets with
# ad hoc signing on a hosted macOS runner. Always exits 0 after the build;
# the findings are the logs in out/<variant>/.
# usage: run.sh <plan|sandbox-min|group-only|ext-kc|kc-own>
set -uo pipefail
VARIANT=${1:?variant}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$PWD/out/$VARIANT
W=/private/tmp/sinete-s0
BUILD=$PWD/build/$VARIANT
rm -rf "$OUT" "$BUILD" "$W"
mkdir -p "$OUT" "$BUILD" "$W/probe"
sec() { printf '\n===== %s =====\n' "$*" | tee -a "$OUT/summary.txt"; }
run() { echo "\$ $*" >> "$OUT/commands.txt"; "$@" 2>&1; }

sec "environment"
{ sw_vers; uname -m; xcrun swiftc --version; csrutil status; spctl --status; } 2>&1 | tee -a "$OUT/summary.txt"
OSSL=$(brew --prefix openssl@3 2>/dev/null)/bin/openssl
[ -x "$OSSL" ] || { brew install openssl@3 >/dev/null 2>&1; OSSL=$(brew --prefix openssl@3)/bin/openssl; }
"$OSSL" version | tee -a "$OUT/summary.txt"

sec "keys and certificates generated for this run"
cd "$W"
"$OSSL" req -x509 -newkey rsa:3072 -nodes -keyout root.key -out root.pem -days 2 -subj "/CN=Sinete S0 Root" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
"$OSSL" req -new -newkey rsa:3072 -nodes -keyout inter.key -out inter.csr -subj "/CN=Sinete S0 Intermediate" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > inter.ext
"$OSSL" x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 2 -extfile inter.ext 2>/dev/null
"$OSSL" req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=Sinete S0 Leaf" 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > leaf.ext
"$OSSL" x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -CAcreateserial -out leaf.pem -days 2 -extfile leaf.ext 2>/dev/null
"$OSSL" rsa -in leaf.key -traditional -outform DER -out leaf.key.der 2>/dev/null
"$OSSL" x509 -in leaf.pem -outform DER -out leaf.der
"$OSSL" x509 -in inter.pem -outform DER -out inter.der
"$OSSL" x509 -in leaf.pem -pubkey -noout > leaf.pub.pem
cp root.pem roots.pem
"$OSSL" req -x509 -newkey rsa:2048 -nodes -keyout srv.key -out srv.pem -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null
chmod -R a+rX "$W"
ls -l "$W" | tee -a "$OUT/summary.txt"
cd - >/dev/null

sec "build"
APP="$BUILD/SinetePOC.app"
EXT="$APP/Contents/PlugIns/SinetePOCToken.appex"
mkdir -p "$APP/Contents/MacOS" "$EXT/Contents/MacOS"
cp "$HERE/app-Info.plist" "$APP/Contents/Info.plist"
cp "$HERE/ext-Info.plist" "$EXT/Contents/Info.plist"
swiftc -O -parse-as-library -module-name SinetePOCToken -application-extension \
  -framework CryptoTokenKit -framework Security -framework Foundation \
  -Xlinker -e -Xlinker _NSExtensionMain \
  "$HERE/Extension.swift" -o "$EXT/Contents/MacOS/SinetePOCToken" || exit 1
swiftc -O -module-name SinetePOC -framework CryptoTokenKit -framework Security -framework Foundation \
  "$HERE/Host.swift" -o "$APP/Contents/MacOS/SinetePOC" || exit 1
swiftc -O -module-name probe -framework Security "$HERE/Probe.swift" -o "$BUILD/s0probe" || exit 1
swiftc -O -module-name peer -framework Security "$HERE/PeerProbe.swift" -o "$BUILD/peerprobe" || exit 1

sec "sign ad hoc (variant $VARIANT)"
EXC='<key>com.apple.security.temporary-exception.files.absolute-path.read-only</key><array><string>/private/tmp/sinete-s0/</string></array>
<key>com.apple.security.temporary-exception.files.absolute-path.read-write</key><array><string>/private/tmp/sinete-s0/peer.sock</string></array>
<key>com.apple.security.network.client</key><true/>
<key>com.apple.security.temporary-exception.sbpl</key><array><string>(allow network-outbound (literal "/private/tmp/sinete-s0/peer.sock"))</string></array>'
GROUP='<key>com.apple.security.application-groups</key><array><string>group.dev.ryro.sinete.s0</string></array>'
KC='<key>keychain-access-groups</key><array><string>dev.ryro.sinete.s0</string><string>com.apple.token</string></array>'
KC1='<key>keychain-access-groups</key><array><string>dev.ryro.sinete.s0</string></array>'
AID='<key>com.apple.application-identifier</key><string>ABCDE12345.dev.ryro.sinete.s0.token</string><key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>'
AIDAPP='<key>com.apple.application-identifier</key><string>ABCDE12345.dev.ryro.sinete.s0</string><key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>'
wrap() { printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n%s\n</dict></plist>\n' "$1"; }
SB='<key>com.apple.security.app-sandbox</key><true/>'
case "$VARIANT" in
  plan) wrap "$SB $GROUP $KC $EXC" > "$BUILD/ext.ent"; wrap "$GROUP $KC" > "$BUILD/app.ent" ;;
  group-only) wrap "$SB $GROUP $EXC" > "$BUILD/ext.ent"; wrap "$GROUP" > "$BUILD/app.ent" ;;
  sandbox-min|control) wrap "$SB $EXC" > "$BUILD/ext.ent"; wrap "" > "$BUILD/app.ent" ;;
  ext-kc) wrap "$SB $KC1 $EXC" > "$BUILD/ext.ent"; wrap "" > "$BUILD/app.ent" ;;
  ext-appid) wrap "$SB $AID $EXC" > "$BUILD/ext.ent"; wrap "" > "$BUILD/app.ent" ;;
  appid-both) wrap "$SB $AID $EXC" > "$BUILD/ext.ent"; wrap "$AIDAPP" > "$BUILD/app.ent" ;;
  kc-own) wrap "$SB $KC1 $EXC" > "$BUILD/ext.ent"; wrap "$KC1" > "$BUILD/app.ent" ;;
esac
cat "$BUILD/ext.ent" "$BUILD/app.ent" | tee -a "$OUT/summary.txt" >/dev/null
run codesign --force -s - --entitlements "$BUILD/ext.ent" "$EXT" | tee -a "$OUT/codesign.txt"
run codesign --force -s - --entitlements "$BUILD/app.ent" "$APP" | tee -a "$OUT/codesign.txt"
run codesign -dvvv --entitlements - "$EXT" 2>&1 | tee -a "$OUT/codesign.txt"
run codesign -dvvv --entitlements - "$APP" 2>&1 | tee -a "$OUT/codesign.txt"
run codesign --verify --deep --strict --verbose=4 "$APP" 2>&1 | tee -a "$OUT/codesign.txt"
spctl --assess -vv --type exec "$APP" 2>&1 | tee -a "$OUT/codesign.txt"

sec "start log capture and the peer probe"
PRED='subsystem == "com.apple.CryptoTokenKit" OR subsystem == "dev.ryro.sinete.s0" OR process == "ctkd" OR process == "taskgated" OR process == "amfid" OR process == "SinetePOCToken" OR process == "SinetePOC" OR process == "pkd" OR process == "securityd" OR process == "syspolicyd" OR eventMessage CONTAINS "SinetePOC"'
sudo log stream --style compact --predicate "$PRED" > "$OUT/log-stream.txt" 2>&1 &
LOGPID=$!
GC="$HOME/Library/Group Containers/group.dev.ryro.sinete.s0"
mkdir -p "$GC"
"$BUILD/peerprobe" "$W/peer.sock" "$GC/peer.sock" > "$OUT/peerprobe.txt" 2>&1 &
PEERPID=$!
sleep 3

if [ "$VARIANT" = control ]; then
  sec "control: the same identity imported into the login keychain (no token)"
  PW=$(openssl rand -hex 12)
  "$OSSL" pkcs12 -export -inkey "$W/leaf.key" -in "$W/leaf.pem" -certfile "$W/inter.pem" -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -out "$W/leaf.p12" -passout "pass:$PW" 2>&1
  security unlock-keychain -p "" "$HOME/Library/Keychains/login.keychain-db" 2>&1 | tee -a "$OUT/summary.txt"
  perl -e 'alarm 60; exec @ARGV' -- security import "$W/leaf.p12" -k "$HOME/Library/Keychains/login.keychain-db" -P "$PW" -A 2>&1 | tee -a "$OUT/summary.txt"
  perl -e 'alarm 60; exec @ARGV' -- security import "$W/inter.pem" -k "$HOME/Library/Keychains/login.keychain-db" -A 2>&1 | tee -a "$OUT/summary.txt"
  security set-key-partition-list -S apple-tool:,apple:,unsigned: -s -k "" "$HOME/Library/Keychains/login.keychain-db" 2>&1 | tail -2 | tee -a "$OUT/summary.txt"
  security find-identity -v 2>&1 | tee -a "$OUT/summary.txt"
else
sec "register: install, launch the host app, pluginkit"
mkdir -p "$HOME/Applications"
rm -rf "$HOME/Applications/SinetePOC.app"
cp -R "$APP" "$HOME/Applications/SinetePOC.app"
INSTALLED="$HOME/Applications/SinetePOC.app"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$INSTALLED" 2>&1 | tail -2
run pluginkit -a "$INSTALLED/Contents/PlugIns/SinetePOCToken.appex" | tee -a "$OUT/pluginkit.txt"
run pluginkit -e use -i dev.ryro.sinete.s0.token | tee -a "$OUT/pluginkit.txt"
open -n -a "$INSTALLED" --stdout "$OUT/host.txt" --stderr "$OUT/host.txt"
for i in 1 2 3 4 5 6; do
  sleep 5
  echo "--- poll $i" >> "$OUT/pluginkit.txt"
  pluginkit -mAvvv -p com.apple.ctk-tokens 2>&1 | tee -a "$OUT/pluginkit.txt" | grep -i sinete || true
  security list-smartcards 2>&1 | tee -a "$OUT/smartcards.txt"
  grep -q 'registered=true' "$OUT/host.txt" 2>/dev/null && break
done
echo "--- host.txt"; cat "$OUT/host.txt" | tee -a "$OUT/summary.txt"
sleep 10
security list-smartcards 2>&1 | tee -a "$OUT/smartcards.txt" | tee -a "$OUT/summary.txt"
security find-identity -v 2>&1 | tee -a "$OUT/summary.txt"
security list-keychains 2>&1 | tee -a "$OUT/summary.txt"
ps aux | grep -E 'ctkd|SinetePOC' | grep -v grep | tee -a "$OUT/summary.txt"

fi

sec "SecItemCopyMatching + signatures"
perl -e 'alarm 90; exec @ARGV' -- "$BUILD/s0probe" "$W/probe" 2>&1 | tee "$OUT/probe.txt" | tee -a "$OUT/summary.txt"
for f in "$W"/probe/*.sig; do
  [ -e "$f" ] || continue
  n=$(basename "$f" .sig)
  case "$n" in
    pkcs1-sha256) "$OSSL" pkeyutl -verify -pubin -inkey "$W/leaf.pub.pem" -in "$W/probe/$n.digest" -sigfile "$f" -pkeyopt digest:sha256 2>&1 | sed "s/^/OSSL $n pkcs1: /" ;;
    pkcs1-sha384) "$OSSL" pkeyutl -verify -pubin -inkey "$W/leaf.pub.pem" -in "$W/probe/$n.digest" -sigfile "$f" -pkeyopt digest:sha384 2>&1 | sed "s/^/OSSL $n pkcs1: /" ;;
    pkcs1-sha512) "$OSSL" pkeyutl -verify -pubin -inkey "$W/leaf.pub.pem" -in "$W/probe/$n.digest" -sigfile "$f" -pkeyopt digest:sha512 2>&1 | sed "s/^/OSSL $n pkcs1: /" ;;
    pss-*)
      h=${n#pss-}; hl=$(( ${h#sha} / 8 ))
      for salt in "$hl" 0 -2; do
        r=$("$OSSL" pkeyutl -verify -pubin -inkey "$W/leaf.pub.pem" -in "$W/probe/$n.digest" -sigfile "$f" \
          -pkeyopt rsa_padding_mode:pss -pkeyopt digest:"$h" -pkeyopt rsa_mgf1_md:"$h" -pkeyopt rsa_pss_saltlen:"$salt" 2>&1)
        echo "OSSL $n pss saltlen=$salt: $r"
      done ;;
  esac
done 2>&1 | tee -a "$OUT/probe.txt" | tee -a "$OUT/summary.txt"
echo "--- peerprobe"; cat "$OUT/peerprobe.txt" | tee -a "$OUT/summary.txt"

sec "Chrome against a TLS server that requires a client certificate"
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [ -x "$CHROME" ]; then
  "$CHROME" --version | tee -a "$OUT/summary.txt"
  POL='{"pattern":"https://127.0.0.1:8443","filter":{}}'
  sudo mkdir -p "/Library/Managed Preferences"
  python3 - "$POL" "$W/com.google.Chrome.plist" <<'PY'
import plistlib,sys
plistlib.dump({"AutoSelectCertificateForUrls":[sys.argv[1]]}, open(sys.argv[2],"wb"))
PY
  sudo cp "$W/com.google.Chrome.plist" "/Library/Managed Preferences/com.google.Chrome.plist"
  sudo chown root:wheel "/Library/Managed Preferences/com.google.Chrome.plist"
  sudo chmod 644 "/Library/Managed Preferences/com.google.Chrome.plist"
  sudo killall cfprefsd 2>/dev/null || true
  UDP=$(mktemp -d)
  perl -e 'alarm 40; exec @ARGV' -- "$CHROME" --headless=new --disable-gpu --no-first-run --user-data-dir="$UDP" \
    --virtual-time-budget=5000 --dump-dom chrome://policy > "$OUT/chrome-policy.html" 2>/dev/null
  grep -o -i 'AutoSelectCertificateForUrls[^<]*' "$OUT/chrome-policy.html" | head -3 | tee -a "$OUT/summary.txt"
  ls -la "/Library/Managed Preferences/" 2>&1 | tee -a "$OUT/summary.txt"
  cat "$W/root.pem" "$W/inter.pem" > "$W/trusted.pem"
  for ver in tls1_3-none tls1_2-none; do
    v=${ver%%-*}; cas=${ver##*-}
    if [ "$cas" = root ]; then CAFLAG="-CAfile $W/roots.pem"; else CAFLAG="-verifyCAfile $W/trusted.pem -partial_chain"; fi
    echo "--- server $ver" | tee -a "$OUT/summary.txt"
    "$OSSL" s_server -accept 8443 -"$v" -cert "$W/srv.pem" -key "$W/srv.key" $CAFLAG \
      -Verify 3 -verify_return_error -www -msg > "$OUT/server-$ver.txt" 2>&1 &
    SPID=$!
    sleep 2
    UD=$(mktemp -d)
    perl -e 'alarm 60; exec @ARGV' -- "$CHROME" --headless=new --disable-gpu --no-first-run --user-data-dir="$UD" \
      --ignore-certificate-errors --log-net-log="$OUT/netlog-$ver.json" --virtual-time-budget=15000 --dump-dom https://127.0.0.1:8443/ \
      > "$OUT/chrome-$ver.txt" 2> "$OUT/chrome-$ver.err"
    echo "chrome exit=$?" | tee -a "$OUT/summary.txt"
    head -c 600 "$OUT/chrome-$ver.txt" | tee -a "$OUT/summary.txt"
    kill $SPID 2>/dev/null; wait $SPID 2>/dev/null
    python3 - "$OUT/netlog-$ver.json" <<'PY' 2>&1 | tee -a "$OUT/summary.txt"
import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception as e:
    print("netlog unreadable",e); sys.exit()
names={v:k for k,v in d["constants"]["logEventTypes"].items()}
for e in d["events"]:
    n=names.get(e["type"],"")
    if n.startswith("SSL_CLIENT_CERT") or n in("SSL_HANDSHAKE_ERROR","SSL_CERTIFICATES_RECEIVED","CERT_VERIFIER_JOB") or "CLIENT_CERT" in n:
        print("NETLOG",n,json.dumps(e.get("params",{}))[:400])
PY
    echo "--- server received messages ($ver)" | tee -a "$OUT/summary.txt"
    grep -n -A3 -E '^<<< .*(Certificate|CertificateVerify)|certificate_required|decode_error|verify error|depth=' "$OUT/server-$ver.txt" | cut -c1-160 | head -60 | tee -a "$OUT/summary.txt"
    echo "--- server log highlights ($ver)" | tee -a "$OUT/summary.txt"
    grep -nE 'Signature Algorithm|signature_algorithm|CertificateVerify|Certificate, Length|ERROR|error|verify|Client certificate|subject=|depth' "$OUT/server-$ver.txt" | head -60 | tee -a "$OUT/summary.txt"
  done
else
  echo "no Chrome on this runner" | tee -a "$OUT/summary.txt"
fi

sec "system logs"
sleep 3
kill $LOGPID $PEERPID 2>/dev/null
sudo log show --last 30m --style compact --predicate "$PRED" > "$OUT/log-show.txt" 2>&1
wc -l "$OUT/log-show.txt" "$OUT/log-stream.txt" | tee -a "$OUT/summary.txt"
grep -iE 'sinete|ctk|CryptoTokenKit|entitle|restricted|taskgated|amfid|not permitted|denied|killed|sandbox' "$OUT/log-show.txt" | head -80 | tee -a "$OUT/summary.txt"
ls ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports 2>/dev/null | grep -i -E 'sinete|ctkd' | tee -a "$OUT/summary.txt"
cp ~/Library/Logs/DiagnosticReports/*Sinete* ~/Library/Logs/DiagnosticReports/ctkd* "$OUT"/ 2>/dev/null || true
pkill -f SinetePOC 2>/dev/null || true
exit 0
