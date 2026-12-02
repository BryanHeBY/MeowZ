#!/usr/bin/env bash
# Flatten platform artifacts and verify the checksums before they can be released.
set -euo pipefail

input=${1:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR}
output=${2:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR}

mkdir -- "$output"
while IFS= read -r -d '' file; do
  name=${file##*/}
  case "$name" in
    *.tar.gz|*.zip|*.ipk|*.apk|*.sha256) ;;
    *) echo "Unexpected release asset: $file" >&2; exit 1 ;;
  esac
  if [[ -e "$output/$name" ]]; then
    echo "Duplicate release asset: $name" >&2
    exit 1
  fi
  cp -- "$file" "$output/$name"
done < <(find "$input" -type f -print0)

cd "$output"
export LC_ALL=C
shopt -s nullglob
unix=(*.tar.gz)
windows=(*.zip)
ipk=(*.ipk)
apk=(*.apk)
if (( ${#unix[@]} == 0 || ${#windows[@]} == 0 || ${#ipk[@]} == 0 || ${#apk[@]} == 0 )); then
  echo 'Expected Unix, Windows, and both OpenWrt package formats' >&2
  exit 1
fi
assets=("${unix[@]}" "${windows[@]}" "${ipk[@]}" "${apk[@]}")
checksums=(*.sha256)
if (( ${#assets[@]} != ${#checksums[@]} )); then
  echo 'Expected a SHA-256 sidecar for every release asset' >&2
  exit 1
fi

for name in "${assets[@]}"; do
  hash=$(sha256sum -- "$name")
  if [[ ! -f "$name.sha256" || $(<"$name.sha256") != "$hash" ]]; then
    echo "Release checksum is missing or incorrect: $name.sha256" >&2
    exit 1
  fi
  printf '%s\n' "$hash"
done | sort -k2 >SHA256SUMS
