#!/usr/bin/env bash
# Install a pinned, static apk-tools 3 binary (for `apk mkpkg`, used by
# build-apk.sh) into <dir>/apk. Linux x86_64 / aarch64 only.
#
# The binary comes from Alpine's `apk-tools-static` package, Alpine's own
# bootstrap channel for apk. gitlab.alpinelinux.org (the source repo) sits
# behind bot protection that rejects CI clones, so building from source is not
# reliable from GitHub runners. The download is verified against the sha256
# pinned below.
#
# Alpine drops superseded versions from the repository. Only for an
# explicit 404/410, use the signed v3 index and verify the active package.
# A failed checksum or a transient download error is always fatal.
#
# Usage: install-apk-tools.sh <dir>
#   If <dir>/apk already reports the pinned version, nothing is downloaded
#   (so the directory can be cached between CI runs).

set -euo pipefail

APK_TOOLS_VERSION="3.0.15-r0"
ALPINE_BRANCH="v3.24"
SHA256_X86_64="faa51811a01dac892d233192b8e11c56795f93aa97ddf1f7642e93146e358e99"
SHA256_AARCH64="e9fa4d53b611dc2d985a5a30beea4c7917eddcc2f415d34ad11e08580fadaa87"

dest="${1:?usage: install-apk-tools.sh <dir>}"

case "$(uname -m)" in
    x86_64)          arch=x86_64;  want="$SHA256_X86_64" ;;
    aarch64 | arm64) arch=aarch64; want="$SHA256_AARCH64" ;;
    *) echo "install-apk-tools.sh: unsupported host arch $(uname -m)" >&2; exit 1 ;;
esac

# `apk --version` prints e.g. "apk-tools 3.0.8-r0, compiled for x86_64."
if [ -x "$dest/apk" ] && "$dest/apk" --version 2>/dev/null | grep -q "^apk-tools ${APK_TOOLS_VERSION},"; then
    echo "apk-tools ${APK_TOOLS_VERSION} already present in ${dest}"
    exit 0
fi

mkdir -p "$dest"
pkg="$dest/apk-tools-static-${APK_TOOLS_VERSION}.${arch}.apk"
if [ ! -f "$pkg" ]; then
    url="https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/main/${arch}/apk-tools-static-${APK_TOOLS_VERSION}.apk"
    staged="$(mktemp "$dest/.apk-tools.XXXXXX")"
    trap 'rm -f "$staged"' EXIT
    code="$(curl -sSL --retry 3 --write-out '%{http_code}' -o "$staged" "$url")"
    case "$code" in
        200) mv "$staged" "$pkg" ;;
        404|410) bash "$(dirname "$0")/install-apk-tools-index.sh" "$dest"; exit ;;
        *) echo "install-apk-tools.sh: pinned download returned HTTP $code" >&2; exit 1 ;;
    esac
fi

got="$(sha256sum "$pkg" | cut -d' ' -f1)"
if [ "$got" != "$want" ]; then
    echo "install-apk-tools.sh: sha256 mismatch for ${pkg}" >&2
    echo "  expected ${want}" >&2
    echo "  got      ${got}" >&2
    rm -f "$pkg"
    exit 1
fi

# The package is a gzip'd tar (signature segment first, which tar ignores).
# GNU tar warns about apk's "unknown extended header keyword"s; harmless.
tar -xzf "$pkg" -C "$dest" sbin/apk.static
mv "$dest/sbin/apk.static" "$dest/apk"
rmdir "$dest/sbin"
rm -f "$pkg"
"$dest/apk" --version
