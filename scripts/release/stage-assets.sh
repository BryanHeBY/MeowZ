#!/usr/bin/env bash
# Flatten platform artifacts and verify the checksums before they can be released.
set -euo pipefail

input=${1:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR LABEL [PUBLISHED_VERSION [VERSION ANDROID]]}
output=${2:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR LABEL [PUBLISHED_VERSION]}
label=${3:?usage: stage-assets.sh INPUT_DIR OUTPUT_DIR LABEL [PUBLISHED_VERSION]}
published_version=${4:-}
version=${5:-}
android=${6:-}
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

declare -A files=()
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
  if [[ ${files["$name"]+present} ]]; then
    echo "Duplicate release asset: $name" >&2
    exit 1
  fi
  files[$name]=$file
done < <(find "$input" -type f -print0)

if [[ -n $version || -n $android ]]; then
  if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ||
        ( $android != true && $android != false ) ||
        ( -n $published_version && $published_version != "$version" ) ]]; then
    echo 'Expected release version and Android producer status' >&2
    exit 1
  fi
  # Match the producers in build.yml and release.yml, including previews.
  expected=()
  for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
    aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf \
    armv7-unknown-linux-musleabihf x86_64-unknown-linux-gnu \
    riscv64gc-unknown-linux-musl x86_64-apple-darwin aarch64-apple-darwin; do
    expected+=("$archive_prefix$target.tar.gz")
  done
  for arch in x86_64 aarch64 i686; do
    expected+=("$archive_prefix$arch-pc-windows-msvc.zip")
  done
  for arch in x86_64 aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76; do
    expected+=("${package_prefix}_${version}-1_${arch}.ipk" "${package_prefix}_${version}-r1_${arch}.apk")
  done
  expected+=("luci-app-${package_prefix}_${version}-1_all.ipk" "luci-app-${package_prefix}_${version}-r1_all.apk")
  if [[ $android == true ]]; then
    expected+=("meowz-android-ffi-${label}-full.zip")
  fi
  for name in "${expected[@]}"; do
    for required in "$name" "$name.sha256"; do
      if [[ ! ${files["$required"]+present} ]]; then
        echo "Missing release asset: $required" >&2
        exit 1
      fi
    done
  done
  if (( ${#files[@]} != 2 * ${#expected[@]} )); then
    echo 'Unexpected file outside the release asset matrix' >&2
    exit 1
  fi
fi

mkdir -- "$output"
for name in "${!files[@]}"; do
  cp -- "${files[$name]}" "$output/$name"
done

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
