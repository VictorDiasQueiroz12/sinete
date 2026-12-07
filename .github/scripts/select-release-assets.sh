#!/usr/bin/env bash
set -euo pipefail

tag=$1
signing_configured=$2
cd dist

msi=sinete-windows-x86_64.msi
warning=
if [[ "$tag" == v*-* && "$signing_configured" == false ]]; then
  msi=sinete-windows-x86_64-unsigned.msi
  mv -- ../unsigned-msi/sinete-windows-x86_64.msi "$msi"
  warning='**Windows installer warning:** `sinete-windows-x86_64-unsigned.msi` is unsigned. Windows SmartScreen will warn. Before installing, verify its SHA-256 against `SHA256SUMS` and verify its build provenance with `gh attestation verify sinete-windows-x86_64-unsigned.msi --repo ryro-hq/sinete`.'
elif [[ ! -f "$msi" ]]; then
  echo "::error::The required signed Windows MSI is missing. Check tag protection and the release signing configuration."
  exit 1
fi

assets=(
  "sinete-${tag}-x86_64-unknown-linux-gnu.tar.gz"
  "sinete-${tag}-x86_64-unknown-linux-musl.tar.gz"
  "$msi"
)
if [[ "$tag" == *-* ]]; then
  assets+=(sinete-macos-arm64-preview.zip sinete-windows-x86_64-preview.zip)
fi
shopt -s nullglob
actual=(*.tar.gz *.zip *.msi)
if [[ "${#actual[@]}" -ne "${#assets[@]}" ]]; then
  echo "::error::Unexpected release asset count. Expected ${#assets[@]} archives and installers, found ${#actual[@]}."
  exit 1
fi
sha256sum -- "${assets[@]}" > SHA256SUMS
sha256sum --check SHA256SUMS
printf 'release_warning=%s\n' "$warning" >> "$GITHUB_OUTPUT"
