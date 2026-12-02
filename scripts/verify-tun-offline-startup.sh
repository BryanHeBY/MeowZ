#!/usr/bin/env bash
# Real Linux CLI regression. Requires iproute2, curl, Python 3, /dev/net/tun and user namespaces.
# The only route/adapter mutations occur in a new user+network namespace;
# the synthetic uplink has no peer outside it.
set -euo pipefail
test "$#" = 1
source_meowz=$(realpath -e -- "$1")
test -f "$source_meowz"
test -x "$source_meowz"
# Use /tmp explicitly: hosted checkout ancestors may not be traversable
# after entering a user namespace, even when the outer executable check succeeds.
work=$(mktemp -d /tmp/meowz-tun-offline.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
meowz="$work/meowz"
install -m 0700 -- "$source_meowz" "$meowz"
digest=$(sha256sum < "$source_meowz")
test "$(sha256sum < "$meowz")" = "$digest"
printf 'Staged CLI SHA-256: %s\n' "${digest%% *}"
if ! "$meowz" --version; then
    id >&2
    findmnt -n -T "$meowz" -o TARGET,OPTIONS >&2
    exit 1
fi
unshare --user --map-root-user --net bash -se -- "$meowz" "$work" <<'NS'
set -euo pipefail
meowz=$1
work=$2
if ! "$meowz" --version; then
    id >&2
    namei -om "$meowz" >&2
    findmnt -n -T "$meowz" -o TARGET,OPTIONS >&2
    exit 1
fi
child=
progress_reader=
cleanup() {
    if [[ -n "$child" ]]; then kill "$child" 2>/dev/null || true; wait "$child" || true; fi
    if [[ -n "$progress_reader" ]]; then kill "$progress_reader" 2>/dev/null || true; wait "$progress_reader" || true; fi
}
trap cleanup EXIT
test -c /dev/net/tun
ip link set lo up
ip link add uplink type veth peer name peer
# Do not let the kernel insert tentative/generated link-local routes
# after our baseline. IPv6 stays enabled, with static sentinels below.
ip link set dev uplink addrgenmode none
ip link set dev peer addrgenmode none
ip addr add 192.0.2.2/24 dev uplink
ip link set uplink up
ip link set peer up
ip -6 addr add 2001:db8:1::2/64 dev uplink nodad
ip -6 route add 2001:db8:2::/64 dev uplink table 4242
ip -6 rule add pref 4242 to 2001:db8:2::/64 table 4242
snapshot() {
    # Preserve every field and duplicate record; only normalize key and
    # record ordering, which can vary across iproute2 dumps.
    ip -j "$@" | python3 -c '
import json, sys
for row in sorted(json.dumps(item, sort_keys=True) for item in json.load(sys.stdin)):
    print(row)
'
}
capture_snapshot() {
    local suffix=$1
    snapshot -4 route show table all > "$work/routes.$suffix" || return 1
    snapshot -6 route show table all > "$work/routes6.$suffix" || return 1
    snapshot -4 rule show > "$work/rules.$suffix" || return 1
    snapshot -6 rule show > "$work/rules6.$suffix" || return 1
}
capture_snapshot before
grep -q '2001:db8:2::/64' "$work/routes6.before"
python3 -c 'import json, sys
if not any(str(json.loads(line).get("priority")) == "4242" for line in sys.stdin):
    sys.exit("missing IPv6 policy sentinel")
' < "$work/rules6.before"
cat > "$work/config.yaml" <<'YAML'
log-level: info
mode: direct
dns:
  enable: false
tun:
  enable: true
  device: meowz-wait
  auto-route: global
  dns-hijack: []
rules:
  - MATCH,DIRECT
YAML
start() {
    "$meowz" -d "$work" -f "$work/config.yaml" --ext-ctl-unix "$work/control.sock" "$@" >"$work/core.log" 2>&1 &
    child=$!
}
assert_no_capture() {
    test ! -e "$work/control.sock" || return 1
    if ip link show dev meowz-wait >/dev/null 2>&1; then
        echo 'Unexpected TUN interface while startup is pending' >&2
        return 1
    fi
    # Explicit propagation keeps tests strict even in a conditional caller.
    capture_snapshot now || return 1
    local table
    for table in routes routes6 rules rules6; do
        diff -u "$work/$table.before" "$work/$table.now" || return 1
    done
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
[[ "$rc" == 0 ]] || { cat "$work/core.log" >&2; exit 1; }
grep -q "SIGTERM before TUN startup" "$work/core.log"
assert_no_capture
# Own the exact child and both private endpoints. Neither FIFO remains
# open in any unrelated process.
mkfifo -m 600 "$work/scoped-progress" "$work/scoped-cancel"
cat "$work/scoped-progress" > "$work/scoped-frames" &
progress_reader=$!
# Linux O_RDWR avoids a blocking parent open if a failing child never
# reaches descriptor adoption. Do not let the child inherit the writer.
exec 7<>"$work/scoped-cancel"
"$meowz" -d "$work" -f "$work/config.yaml" --ext-ctl-unix "$work/control.sock" \
    --wait-for-physical-route --startup-progress-fd 3 --startup-cancel-fd 4 \
    7>&- 3>"$work/scoped-progress" 4<"$work/scoped-cancel" >"$work/core.log" 2>&1 &
child=$!
for ((n=0; n<80; n++)); do
    kill -0 "$child" || { cat "$work/core.log" >&2; exit 1; }
    if grep -Fxq waiting-tun "$work/scoped-frames"; then break; fi
    sleep 0.05
done
grep -Fxq waiting-tun "$work/scoped-frames"
assert_no_capture
printf 'cancel-tun\n' >&7
exec 7>&-
for ((n=0; n<80; n++)); do
    kill -0 "$child" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$child" 2>/dev/null; then
    cat "$work/core.log" >&2
    exit 1
fi
wait "$child"
child=
wait "$progress_reader"
progress_reader=
printf 'waiting\nwaiting-tun\ncancelled-tun\n' | diff -u - "$work/scoped-frames"
assert_no_capture
echo 'Verified exact owned child accepted scoped cancellation before capture with complete EOF receipt'

# Inherit a private write end across exec, as the packaged supervisor does.
mkfifo -m 600 "$work/progress"
cat "$work/progress" > "$work/frames" &
progress_reader=$!
"$meowz" -d "$work" -f "$work/config.yaml" --ext-ctl-unix "$work/control.sock"     --wait-for-physical-route --startup-progress-fd 3 3>"$work/progress" >"$work/core.log" 2>&1 &
child=$!
sleep 12
kill -0 "$child"
assert_no_capture
test "$(cat "$work/frames")" = waiting
# A lower-metric route for one traffic class cannot carry ordinary dials.
ip route add default tos 0x10 dev peer metric 10
ip route add default via 192.0.2.1 dev uplink metric 100
for ((n=0; n<80; n++)); do
    kill -0 "$child" || { cat "$work/core.log" >&2; exit 1; }
    if ip link show dev meowz-wait >/dev/null 2>&1 &&
        curl -fsS --noproxy '*' --max-time 1 --unix-socket "$work/control.sock" http://localhost/version >"$work/version.json" 2>/dev/null; then
        grep -q '"version"' "$work/version.json"
        grep -Fq "outbound sockets bound to 'uplink'" "$work/core.log"
        # EOF is part of the progress contract. Poll the reader's exit rather
        # than block forever if a future core accidentally retains the writer.
        for ((frame_wait=0; frame_wait<20; frame_wait++)); do
            kill -0 "$progress_reader" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$progress_reader" 2>/dev/null; then
            echo 'Progress descriptor retained after bootstrap' >&2
            exit 1
        fi
        wait "$progress_reader"
        progress_reader=
        printf 'waiting\nbootstrapping\n' | diff -u - "$work/frames"
        echo 'Legacy 75; capture absent across 12s; graceful SIGTERM; same PID activates TUN and controller; progress frames ordered and closed'
        exit 0
    fi
    sleep 0.25
done
cat "$work/core.log" >&2
exit 1
NS
