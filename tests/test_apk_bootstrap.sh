#!/usr/bin/env bash
# No network, packages or root. Distinguish a genuinely removed pin from
# corrupt bytes and ordinary errors, then exercise the real index verifier.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cat >"$work/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift ;;
        */APKINDEX.tar.gz) echo index >>"$TRACE"; printf 'bad index' >"$out"; exit 0 ;;
    esac
    shift
done
printf 'bad package' >"$out"
echo "$CODE"
CURL
chmod +x "$work/curl"
export PATH="$work:$PATH" TRACE="$work/trace" ALPINE_MIRRORS=https://fixture.invalid
for status in 200 403 404 410 503; do
    : >"$TRACE"
    if CODE=$status bash openwrt/install-apk-tools.sh "$work/$status" >"$work/log" 2>&1; then
        echo "unexpected install for HTTP $status" >&2
        exit 1
    fi
    case "$status" in
        404|410) test -s "$TRACE"; grep -q 'APKINDEX verification failed' "$work/log" ;;
        200) test ! -s "$TRACE"; grep -q 'sha256 mismatch' "$work/log" ;;
        *) test ! -s "$TRACE"; grep -q "HTTP $status" "$work/log" ;;
    esac
    test ! -e "$work/$status/apk"
    echo "PASS $status"
done
