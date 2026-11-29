#!/usr/bin/env bash
# Real Linux CLI regression. Requires iproute2, curl, /dev/net/tun and user namespaces.
# The only route/adapter mutations occur in a new user+network namespace;
# the synthetic uplink has no peer outside it.
set -euo pipefail
test "$#" = 1
source_meow=$(realpath -e -- "$1")
test -f "$source_meow"
test -x "$source_meow"
# Use /tmp explicitly: hosted checkout ancestors may not be traversable
# after entering a user namespace, even when the outer executable check succeeds.
work=$(mktemp -d /tmp/meow-tun-offline.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
meow="$work/meow"
install -m 0700 -- "$source_meow" "$meow"
digest=$(sha256sum < "$source_meow")
test "$(sha256sum < "$meow")" = "$digest"
printf 'Staged CLI SHA-256: %s\n' "${digest%% *}"
if ! "$meow" --version; then
    id >&2
    findmnt -n -T "$meow" -o TARGET,OPTIONS >&2
    exit 1
fi
unshare --user --map-root-user --net bash -se -- "$meow" "$work" <<'NS'
set -euo pipefail
meow=$1
work=$2
if ! "$meow" --version; then
    id >&2
    namei -om "$meow" >&2
    findmnt -n -T "$meow" -o TARGET,OPTIONS >&2
    exit 1
fi
child=
cleanup() {
    if [[ -n "$child" ]]; then kill "$child" 2>/dev/null || true; wait "$child" || true; fi
}
trap cleanup EXIT
test -c /dev/net/tun
ip link set lo up
ip link add uplink type veth peer name peer
ip addr add 192.0.2.2/24 dev uplink
ip link set uplink up
ip link set peer up
ip -j -4 route show table all > "$work/routes.before"
ip -j -6 route show table all > "$work/routes6.before"
ip -j -4 rule show > "$work/rules.before"
ip -j -6 rule show > "$work/rules6.before"
cat > "$work/config.yaml" <<'YAML'
log-level: info
mode: direct
dns:
  enable: false
tun:
  enable: true
  device: meow-wait
  auto-route: global
  dns-hijack: []
rules:
  - MATCH,DIRECT
YAML
start() {
    "$meow" -d "$work" -f "$work/config.yaml" --ext-ctl-unix "$work/control.sock" "$@" >"$work/core.log" 2>&1 &
    child=$!
}
assert_no_capture() {
    test ! -e "$work/control.sock"
    if ip link show dev meow-wait >/dev/null 2>&1; then
        echo 'Unexpected TUN interface while startup is pending' >&2
        return 1
    fi
    ip -j -4 route show table all | cmp "$work/routes.before"
    ip -j -6 route show table all | cmp "$work/routes6.before"
    ip -j -4 rule show | cmp "$work/rules.before"
    ip -j -6 rule show | cmp "$work/rules6.before"
}
start
rc=0
wait "$child" || rc=$?
child=
[[ "$rc" == 75 ]] || { cat "$work/core.log" >&2; exit 1; }
assert_no_capture
start --wait-for-physical-route
sleep 12
kill -0 "$child"
assert_no_capture
kill -TERM "$child"
rc=0
wait "$child" || rc=$?
child=
[[ "$rc" == 143 ]]
assert_no_capture
start --wait-for-physical-route
sleep 12
kill -0 "$child"
assert_no_capture
ip route add default via 192.0.2.1 dev uplink
for ((n=0; n<80; n++)); do
    kill -0 "$child" || { cat "$work/core.log" >&2; exit 1; }
    if ip link show dev meow-wait >/dev/null 2>&1 &&
        curl -fsS --noproxy '*' --max-time 1 --unix-socket "$work/control.sock" http://localhost/version >"$work/version.json" 2>/dev/null; then
        grep -q '"version"' "$work/version.json"
        echo 'Legacy 75; pending unchanged across 12s; cancellation signal; same PID activated TUN and controller after route'
        exit 0
    fi
    sleep 0.25
done
cat "$work/core.log" >&2
exit 1
NS
