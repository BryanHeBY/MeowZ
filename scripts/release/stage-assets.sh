#!/usr/bin/env bash
# Flatten platform artifacts and verify the checksums before they can be released.
set -euo pipefail

input=${1:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR LABEL [PUBLISHED_VERSION]}
output=${2:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR LABEL [PUBLISHED_VERSION]}
label=${3:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR LABEL [PUBLISHED_VERSION]}
published_version=${4:-}
if [[ -n $published_version && $label != "v$published_version" ]]; then
  echo "Release label $label does not match published version $published_version" >&2
  exit 1
fi
archive_prefix="meowz-${label}-"
# Retain the original OpenWrt names when rebuilding the v1.0.0 tag.
package_prefix=meowz
if [[ $label == v1.0.0 ]]; then
  package_prefix=meow
fi

mkdir -- "$output"
while IFS= read -r -d '' file; do
  name=${file##*/}
  case "$name" in
    *.ipk|*.apk)
      if [[ $name != "${package_prefix}_"* && $name != "luci-app-${package_prefix}_"* ]]; then
        echo "Unexpected OpenWrt package name: $name" >&2
        exit 1
      fi
      ;;
    "$archive_prefix"*-unknown-linux-*.tar.gz|"$archive_prefix"*-apple-darwin.tar.gz|\
    "$archive_prefix"*-pc-windows-msvc.zip|"meowz-android-ffi-${label}-full.zip"|*.sha256) ;;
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
windows=("$archive_prefix"*-pc-windows-msvc.zip)
ipk=(*.ipk)
apk=(*.apk)
if (( ${#unix[@]} == 0 || ${#windows[@]} == 0 || ${#ipk[@]} == 0 || ${#apk[@]} == 0 )); then
  echo 'Expected Unix, Windows, and both OpenWrt package formats' >&2
  exit 1
fi
assets=("${unix[@]}" *.zip "${ipk[@]}" "${apk[@]}")
checksums=(*.sha256)
if (( ${#assets[@]} != ${#checksums[@]} )); then
  echo 'Expected a SHA-256 sidecar for every release asset' >&2
  exit 1
fi

for name in "${assets[@]}"; do
  hash=$(sha256sum -- "$name")
  if [[ ! -f "$name.sha256" ]]; then
    echo "Missing release checksum: $name.sha256" >&2
    exit 1
  fi
  record=$(<"$name.sha256")
  record=${record%$'\r'}
  # Git for Windows emits the binary-mode marker. Check the original digest
  # and basename, then write portable sidecars and manifest entries.
  if [[ $record != "$hash" && $record != "${hash%% *} *$name" ]]; then
    echo "Release checksum is incorrect: $name.sha256" >&2
    exit 1
  fi
  printf '%s\n' "$hash" > "$name.sha256"
  printf '%s\n' "$hash"
done | sort -k2 >SHA256SUMS

if [[ -n $published_version ]]; then
  printf '%s\n' "$published_version" >version.txt
fi
