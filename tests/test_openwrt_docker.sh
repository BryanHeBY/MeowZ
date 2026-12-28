#!/usr/bin/env bash
# Docker-based OpenWrt side-router end-to-end test.
#
# Stands up a small, self-contained topology out of Docker containers and
# verifies meowz transparently proxies real client traffic through an OpenWrt
# "side router":
#
#     origin (HTTP + UDP echo)                 client1, client2
#        |  meowz-e2e-wan (203.0.113.0/24)           |  meowz-e2e-lan (10.13.37.0/24, internal)
#        +------------- router (OpenWrt) ----------+
#                    eth0 203.0.113.1   eth1 10.13.37.1
#                    meowz + gateway.sh (tproxy) + luci-app-meowz
#
# The LAN is a Docker *internal* network, so a client can reach the origin
# ONLY by being routed and proxied through the router — exactly the side-router
# data path. No access to the real LAN and no physical NIC needed.
#
# Asserts: procd service up; REST API + built-in panel; LuCI Clients asset +
# ACL; nftables gateway table + fwmark policy route; TCP REDIRECT (client -> origin
# over HTTP); UDP TPROXY (client -> origin echo); DNS hijack (fake-ip answer);
# and that a second client works too.
#
# Requirements: docker, and either MEOWZ_BINARY (a prebuilt static musl meowz for
# the Docker server arch) or cargo-zigbuild + zig to build one. The Docker
# host kernel needs nftables TPROXY support. Missing prerequisites skip locally;
# MEOWZ_REQUIRE_DOCKER=1 (set in CI) makes them fail.
#
# Usage: bash tests/test_openwrt_docker.sh
#
# Environment overrides:
#   MEOWZ_BINARY       prebuilt static musl meowz binary for the host arch
#   OPENWRT_VERSION   openwrt/rootfs image version (default below)
#   MEOWZ_PACKAGE_PROXY optional HTTP proxy used only for package downloads
#   KEEP              set to 1 to leave the containers/networks up on exit

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OPENWRT_VERSION="${OPENWRT_VERSION:-24.10.7}"

PFX="meowz-e2e-$$"
NET_WAN="$PFX-wan"
NET_LAN="$PFX-lan"
ROUTER="$PFX-router"
ORIGIN="$PFX-origin"
CLIENTS="$PFX-c1 $PFX-c2"
# The origin sits on a PUBLIC test-net (RFC 5737 TEST-NET-3) so gateway.sh
# actually proxies traffic to it. A 10.x/172.16/192.168 origin would be in the
# reserved-range bypass and get plain-forwarded, never TPROXY'd.
WAN_SUBNET="203.0.113.0/24"
WAN_GW=203.0.113.254
LAN_SUBNET="10.13.37.0/24"
LAN_GW=10.13.37.254
ROUTER_WAN=203.0.113.1
ORIGIN_IP=203.0.113.2
ROUTER_LAN=10.13.37.1
UDP_PORT=9999

PASS=0; FAIL=0
pass() { echo "TEST_PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "TEST_FAIL: $1 ${2:+-- $2}"; FAIL=$((FAIL + 1)); }
skip() {
    if [ "${MEOWZ_REQUIRE_DOCKER:-0}" = 1 ]; then
        echo "FAIL: $1 (Docker coverage is required)"; exit 1
    fi
    echo "SKIP: $1"; exit 0
}

# check <name> <expected-substring> <command...>
check() {
    local name="$1" want="$2"; shift 2
    local out
    local status=0
    out="$("$@" 2>&1)" || status=$?
    if [ "$status" -eq 0 ] && [[ "$out" == *"$want"* ]]; then
        pass "$name"
    else
        fail "$name" "want '$want', got: $(printf '%s' "$out" | tr '\n' '|' | cut -c1-200)"
    fi
}

# Docker client proxy defaults must not redirect this isolated topology's
# requests through a user's host proxy (including package downloads).
NO_PROXY_ENV=(-e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= -e http_proxy= -e https_proxy= -e all_proxy=)

# uclient treats an empty proxy URL as invalid; clear inherited variables before
# optionally installing the explicit package-download proxy.
package_exec() {
    local container="$1"; shift
    docker exec -e MEOWZ_PACKAGE_PROXY="${MEOWZ_PACKAGE_PROXY:-}" "$container" sh -c '
        unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
        if [ -n "$MEOWZ_PACKAGE_PROXY" ]; then
            export HTTP_PROXY="$MEOWZ_PACKAGE_PROXY" HTTPS_PROXY="$MEOWZ_PACKAGE_PROXY"
            export http_proxy="$MEOWZ_PACKAGE_PROXY" https_proxy="$MEOWZ_PACKAGE_PROXY"
        fi
        exec "$@"
    ' sh "$@"
}

rexec() { docker exec "$ROUTER" sh -c "unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; $1"; }

command -v docker >/dev/null 2>&1 || skip "docker not found"
docker info >/dev/null 2>&1 || skip "docker daemon not available"

# Docker may be remote or run inside a VM: use its architecture and kernel.
DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
# These are the architecture names advertised by the OpenWrt rootfs manifests,
# including aarch64_generic (not the usual OCI arm64 spelling).
case "$DOCKER_ARCH" in
    aarch64|arm64) PLAT=linux/aarch64_generic; OW_TAG=armsr-armv8; OW_ARCH=aarch64_generic; RUST_TARGET=aarch64-unknown-linux-musl ;;
    x86_64|amd64)  PLAT=linux/x86_64; OW_TAG=x86-64; OW_ARCH=x86_64; RUST_TARGET=x86_64-unknown-linux-musl ;;
    *) skip "unsupported Docker architecture $DOCKER_ARCH" ;;
esac
IMAGE="openwrt/rootfs:${OW_TAG}-${OPENWRT_VERSION}"

# Linux hosts can load modules explicitly; on Docker Desktop/remote servers,
# the nft rule insertion below checks the actual server kernel instead.
if [ "$(uname -s)" = Linux ]; then
    for m in nf_tables nft_tproxy nft_socket nft_chain_nat nft_nat nft_redir nft_masq nft_fib nft_fib_inet nft_fib_ipv4 nft_fib_ipv6 nf_nat nf_conntrack; do
        sudo -n modprobe "$m" 2>/dev/null || modprobe "$m" 2>/dev/null || true
    done
fi

# --- Build (or locate) the meowz binary for the container arch ---
if [ -n "${MEOWZ_BINARY:-}" ]; then
    BINARY="$MEOWZ_BINARY"
else
    command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1 ||
        skip "no MEOWZ_BINARY and cargo-zigbuild/zig not available"
    echo "=== Building $RUST_TARGET meowz binary ==="
    ( cd "$ROOT_DIR" && cargo zigbuild --release --target "$RUST_TARGET" \
        --no-default-features --features full --bin meowz )
    BINARY="$ROOT_DIR/target/$RUST_TARGET/release/meowz"
fi
[ -f "$BINARY" ] || { echo "FAIL: meowz binary not found: $BINARY"; exit 1; }

WORK="$(mktemp -d)"
cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then echo "KEEP=1: leaving $ROUTER/$ORIGIN/$CLIENTS and $NET_WAN/$NET_LAN up"; rm -rf "$WORK"; return; fi
    docker rm -f $ROUTER $ORIGIN $CLIENTS >/dev/null 2>&1 || true
    docker network rm "$NET_WAN" "$NET_LAN" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== Building ipks ($OW_ARCH) ==="
bash "$ROOT_DIR/openwrt/build-ipk.sh" meowz --binary "$BINARY" --version 0.0.0-e2e --arch "$OW_ARCH" --outdir "$WORK" >/dev/null
bash "$ROOT_DIR/openwrt/build-ipk.sh" luci --version 0.0.0-e2e --outdir "$WORK" >/dev/null

pull_image() {
    local attempt
    docker image inspect "${@: -1}" >/dev/null 2>&1 && return 0
    for attempt in 1 2 3; do
        docker pull "$@" >/dev/null && return 0
        [ "$attempt" -lt 3 ] && sleep $((attempt * 2))
    done
    echo "FAIL: docker pull $* failed" >&2
    return 1
}

echo "=== Pulling $IMAGE and alpine:3.20 ==="
pull_image --platform "$PLAT" "$IMAGE"
pull_image alpine:3.20

echo "=== Networks ==="
# Docker reserves .1 for the bridge gateway, so park it at .254 and use .1 for
# the router (its natural gateway address to the clients).
docker rm -f $ROUTER $ORIGIN $CLIENTS >/dev/null 2>&1 || true
docker network rm "$NET_WAN" "$NET_LAN" >/dev/null 2>&1 || true
docker network create --subnet "$WAN_SUBNET" --gateway "$WAN_GW" "$NET_WAN" >/dev/null
docker network create --internal --subnet "$LAN_SUBNET" --gateway "$LAN_GW" "$NET_LAN" >/dev/null

echo "=== Origin (HTTP + UDP echo on the WAN) ==="
docker run -d "${NO_PROXY_ENV[@]}" --name "$ORIGIN" --network "$NET_WAN" --ip "$ORIGIN_IP" alpine:3.20 sleep infinity >/dev/null
# socat serves both protocols; failure to prepare either is a test failure.
package_exec "$ORIGIN" sh -ec 'apk add -q --no-cache socat >/dev/null'
docker exec -i "$ORIGIN" sh -c 'cat > /resp.sh; chmod +x /resp.sh' <<'EOF'
#!/bin/sh
# Drain the request headers before closing, avoiding resets from unread data.
cr=$(printf '\r')
while IFS= read -r line; do
    [ -n "$line" ] && [ "$line" != "$cr" ] || break
done
printf "HTTP/1.0 200 OK\r\nContent-Length: 9\r\n\r\npong-http"
EOF
docker exec -d "$ORIGIN" socat TCP-LISTEN:80,reuseaddr,fork EXEC:/resp.sh
docker exec -d "$ORIGIN" socat -T10 "UDP-RECVFROM:$UDP_PORT,fork" EXEC:/bin/cat

echo "=== Router (OpenWrt) ==="
docker run -d "${NO_PROXY_ENV[@]}" --name "$ROUTER" --hostname router --platform "$PLAT" \
    --network "$NET_WAN" --ip "$ROUTER_WAN" \
    --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN --tmpfs /tmp \
    --sysctl net.ipv4.ip_forward=1 \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    "$IMAGE" /sbin/init >/dev/null
docker network connect --ip "$ROUTER_LAN" "$NET_LAN" "$ROUTER"

# Wait for procd/ubus and first-boot uci-defaults to finish.
for _ in $(seq 1 60); do
    docker exec "$ROUTER" sh -c 'ubus call system board && [ -z "$(ls /etc/uci-defaults 2>/dev/null)" ]' >/dev/null 2>&1 && break
    sleep 1
done

# OpenWrt-in-Docker hardening + side-router network config.
rexec '
set -e
# procd ujail cannot pivot_root in a container; run jailed services unjailed.
if ! grep -q e2e-shim /sbin/ujail 2>/dev/null; then
  cat > /sbin/ujail <<SHIM
#!/bin/sh
# e2e-shim
while [ \$# -gt 0 ] && [ "\$1" != "--" ]; do shift; done
[ "\$1" = "--" ] && shift
exec "\$@"
SHIM
  chmod 755 /sbin/ujail
fi
# Shutdown umount remounts / read-only, which sticks to the overlay.
/etc/init.d/umount disable 2>/dev/null || true

cat > /etc/config/network <<UCI
config interface "loopback"
	option device "lo"
	option proto "static"
	option ipaddr "127.0.0.1"
	option netmask "255.0.0.0"
config interface "wan"
	option device "eth0"
	option proto "static"
	option ipaddr "'"$ROUTER_WAN"'"
	option netmask "255.255.255.0"
	option gateway "'"$WAN_GW"'"
	list dns "127.0.0.11"
config interface "lan"
	option device "eth1"
	option proto "static"
	option ipaddr "'"$ROUTER_LAN"'"
	option netmask "255.255.255.0"
UCI

# Default firewall already has lan/wan zones + lan->wan forward + wan masq.
/etc/init.d/odhcpd disable 2>/dev/null || true
/etc/init.d/odhcpd stop 2>/dev/null || true
for t in 1 2 3 4 5; do /etc/init.d/network restart; sleep 2; ifstatus lan | grep -q "\"up\": true" && break; done
/etc/init.d/firewall restart >/dev/null 2>&1 || true
'

echo "=== Install ipks ==="
docker exec "$ROUTER" mkdir -p /tmp/ipk
docker exec -i "$ROUTER" sh -c 'cat > /tmp/ipk/meowz.ipk' < "$WORK/meowz_0.0.0-e2e_${OW_ARCH}.ipk"
docker exec -i "$ROUTER" sh -c 'cat > /tmp/ipk/luci.ipk' < "$WORK/luci-app-meowz_0.0.0-e2e_all.ipk"
# Install both packages via opkg, including LuCI dependencies and postinst.
# Containers use their host kernel, so kernel-module packages cannot be
# installed here. nftables userspace and the actual rule probe cover that gap.
package_exec "$ROUTER" sh -ec '
mkdir -p /var/lock
opkg update
opkg install luci-base nftables ip-full
opkg install /tmp/ipk/meowz.ipk
opkg install /tmp/ipk/luci.ipk
' >"$WORK/opkg.log" 2>&1 || { cat "$WORK/opkg.log"; exit 1; }

# Probe capabilities in the router namespace (also works with Docker Desktop).
rexec 'set -e
nft add table inet meowz_probe
nft "add chain inet meowz_probe pre { type filter hook prerouting priority mangle; }"
nft add rule inet meowz_probe pre meta l4proto udp tproxy to :7893
nft delete table inet meowz_probe
' || skip "Docker host kernel lacks nftables TPROXY support"

for path in /usr/bin/meowz /etc/init.d/meowz /etc/config/meowz /etc/meowz/config.yaml /etc/rc.d/S95meowz /www/luci-static/resources/view/meowz/panel.js /www/luci-static/resources/view/meowz/settings.js; do
    check "package installs $path" "INSTALLED" rexec "test -e $path && echo INSTALLED"
done
check "shipped config validates" "VALID" rexec '/usr/bin/meowz -d /etc/meowz -f /etc/meowz/config.yaml -t && echo VALID'
check "meowz command resolves to the packaged engine" "MEOWZ" rexec 'test ! -L /usr/bin/meowz && test -x /usr/bin/meowz && echo MEOWZ'

echo "=== Enable meowz + transparent proxy (tproxy) ==="
rexec '
set -e
uci set meowz.main.enabled=1
uci set meowz.tproxy.enabled=1
uci set meowz.tproxy.mode=tproxy
uci set meowz.tproxy.interface=lan
uci commit meowz
/etc/init.d/meowz restart
'
# gateway.sh loads once meowz has bound the listener.
rexec '/usr/share/meowz/gateway.sh wait && /usr/share/meowz/gateway.sh up' >/dev/null 2>&1
sleep 2

echo "=== Clients (LAN-only; routed through the router) ==="
i=1
for c in $CLIENTS; do
    # Install iproute2 before isolating the client on the LAN (ARP cache tests).
    docker run -d "${NO_PROXY_ENV[@]}" --name "$c" --network "$NET_WAN" \
        --cap-add NET_ADMIN alpine:3.20 sleep infinity >/dev/null
    package_exec "$c" apk --timeout 30 add -q --no-cache iproute2
    docker network disconnect "$NET_WAN" "$c"
    docker network connect --ip "10.13.37.1$i" "$NET_LAN" "$c"
    docker exec "$c" sh -c "ip route replace default via $ROUTER_LAN; printf 'nameserver %s\n' $ROUTER_LAN > /etc/resolv.conf"
    i=$((i + 1))
done
C1="$PFX-c1"; C2="$PFX-c2"

echo ""
echo "=== Assertions ==="

# Router service + control plane
check "procd service running"      "MEOWZ_UP"    bash -c "docker exec $ROUTER sh -c 'pidof meowz >/dev/null && echo MEOWZ_UP'"
check "REST API /version"          "version"    rexec '/usr/libexec/meowz-api GET /version'
check "built-in panel /ui"         "MeowZ"    rexec 'uclient-fetch -q -O - http://127.0.0.1:9090/ui'
check "LuCI Clients asset served"  "meowz Clients" bash -c "docker exec $ROUTER cat /www/luci-static/resources/view/meowz/clients.js"
check "LuCI ACL grants arp exec"   "arp-hijack.sh clients" bash -c "docker exec $ROUTER cat /usr/share/rpcd/acl.d/luci-app-meowz.json"
check "LuCI ACL grants host hints" "getHostHints" bash -c "docker exec $ROUTER cat /usr/share/rpcd/acl.d/luci-app-meowz.json"
check "arp steering off by default" "0"         bash -c "docker exec $ROUTER uci -q get meowz.arp.enabled"

# Firewall / routing plumbing (firewall:false -> only gateway.sh's table)
check "gateway nft table loaded"   "meowz_gateway" bash -c "docker exec $ROUTER nft list tables"
check "tproxy fwmark policy route" "lookup 233"   bash -c "docker exec $ROUTER ip rule"

# Data path: client -> origin, forced through the router + meowz tproxy
check "client1 TCP via tproxy"     "pong-http"  bash -c "docker exec $C1 wget -q -T 10 -O - http://$ORIGIN_IP/probe"
check "client2 TCP via tproxy"     "pong-http"  bash -c "docker exec $C2 wget -q -T 10 -O - http://$ORIGIN_IP/probe"
check "meowz logged client TCP flow" "$ORIGIN_IP:80" bash -c "docker exec $ROUTER logread -e meowz | sed 's/\x1b\[[0-9;]*m//g'"

# DNS hijack: any name resolves to a fake-ip (198.18/16) via the router.
check "DNS hijack returns fake-ip" "198.18."   bash -c "docker exec $C1 nslookup probe.meowz.test $ROUTER_LAN 2>&1 | tail -n +3"

# UDP is mandatory: no successful run may silently omit it.
check "client1 UDP via tproxy" "ping-udp" bash -c "docker exec $C1 sh -c 'echo ping-udp | nc -u -w2 $ORIGIN_IP $UDP_PORT'"
check "meowz logged client UDP flow" "$ORIGIN_IP:$UDP_PORT" bash -c "docker exec $ROUTER logread -e meowz | sed 's/\\x1b\\[[0-9;]*m//g'"
check "mixed-port HTTP proxy relay" "pong-http" docker exec "$C1" sh -c "printf 'GET http://$ORIGIN_IP/probe HTTP/1.1\\r\\nHost: $ORIGIN_IP\\r\\nConnection: close\\r\\n\\r\\n' | nc -w 10 $ROUTER_LAN 7890"

# --- LuCI: rpcd actually loads the meowz ACL group, and the menu is on-device ---
# rpcd ships in the base image; it reads /usr/share/rpcd/acl.d. A root ubus
# login expands the granted access-groups, so the meowz file grants must appear
# in the session's ACLs — the same grants a logged-in LuCI user relies on.
rexec '/etc/init.d/rpcd restart 2>/dev/null; sleep 1'
LOGIN='ubus call session login "{\"username\":\"root\",\"password\":\"\"}"'
check "LuCI rpcd loads arp-hijack grant" "arp-hijack.sh clients" bash -c "docker exec $ROUTER sh -c '$LOGIN'"
check "LuCI rpcd loads meowz-arp grant"   "meowz-arp restart"      bash -c "docker exec $ROUTER sh -c '$LOGIN'"
check "LuCI rpcd loads config grant"     "/etc/meowz"             bash -c "docker exec $ROUTER sh -c '$LOGIN'"
check "LuCI menu registers Clients view" "meowz/clients"          bash -c "docker exec $ROUTER grep -o meowz/clients /usr/share/luci/menu.d/luci-app-meowz.json"

check "random install secret" "SECRET_OK" rexec 'secret=$(uci -q get meowz.main.secret); [ "${#secret}" -eq 64 ] && echo SECRET_OK'
check "unauthenticated API rejected" "401" rexec 'curl --noproxy "*" -s -o /dev/null -w "%{http_code}" http://127.0.0.1:9090/configs'

# Authenticated LuCI API bridge works without cross-origin browser HTTP.
check "LuCI API bridge installed executable" "EXECUTABLE" rexec 'test -x /usr/libexec/meowz-api && echo EXECUTABLE'
check "LuCI API bridge GET" "version" rexec '/usr/libexec/meowz-api GET /version'
check "LuCI RPC grants API bridge" "/usr/libexec/meowz-api GET /version" bash -c "docker exec $ROUTER sh -c '$LOGIN'"
check "LuCI bridge rejects arbitrary destinations" "REJECTED" rexec 'if /usr/libexec/meowz-api GET http://example.com >/dev/null 2>&1; then exit 1; else echo REJECTED; fi'
rexec "/usr/libexec/meowz-api PATCH /configs '{\"mode\":\"direct\"}'"
check "LuCI API bridge changes mode" '"mode":"direct"' rexec '/usr/libexec/meowz-api GET /configs'
rexec "/usr/libexec/meowz-api PATCH /configs '{\"mode\":\"rule\"}'"
restart_meowz_and_wait() {
    local old_pids new_pid
    old_pids=$(rexec 'pidof meowz' 2>/dev/null | tr -d '\r\n' || true)
    rexec '/etc/init.d/meowz restart' || return 1
    for _ in $(seq 1 30); do
        new_pid=$(rexec 'pidof meowz' 2>/dev/null | tr -d '\r\n' || true)
        # Require a single numeric PID distinct from all pre-restart PIDs so an
        # overlapping dying process cannot satisfy the readiness probe.
        case "$new_pid" in
            ''|*[!0-9]*) sleep 1; continue ;;
        esac
        case " $old_pids " in
            *" $new_pid "*) sleep 1; continue ;;
        esac
        if rexec '/usr/libexec/meowz-api GET /version' >/dev/null 2>&1; then
            echo READY
            return 0
        fi
        sleep 1
    done
    return 1
}

rexec 'uci set meowz.main.secret=container-test-secret; uci commit meowz'
check "meowz restarted with configured secret" "READY" restart_meowz_and_wait
check "LuCI API bridge uses configured secret" "version" rexec '/usr/libexec/meowz-api GET /version'
rexec 'uci set meowz.main.secret=""; uci commit meowz'
check "meowz restarted with empty secret" "READY" restart_meowz_and_wait
check "empty secret restricts API to loopback" "LOOPBACK_ONLY" docker exec "$C1" sh -c "if wget -q -T 2 -O /dev/null http://$ROUTER_LAN:9090/configs; then exit 1; else echo LOOPBACK_ONLY; fi"

rexec 'uci set meowz.main.low_memory=1; uci add_list meowz.main.env="MIMALLOC_GENERIC_COLLECT=1000"; uci add_list meowz.main.env="TOKIO_WORKER_THREADS=2"; uci commit meowz'
check "LuCI Settings exposes low_memory flag" "low_memory" bash -c "docker exec $ROUTER cat /www/luci-static/resources/view/meowz/settings.js"
check "meowz restarted with low_memory and env overrides" "READY" restart_meowz_and_wait
check "procd passes low_memory and overridden env vars" "ENV_OK" rexec '
env_dump=$(tr "\0" "\n" < "/proc/$(pidof meowz)/environ")
printf "%s\n" "$env_dump" | grep -qx "MIMALLOC_ALLOW_THP=0" &&
printf "%s\n" "$env_dump" | grep -qx "MIMALLOC_PURGE_DELAY=0" &&
printf "%s\n" "$env_dump" | grep -qx "MIMALLOC_GENERIC_COLLECT=1000" &&
! printf "%s\n" "$env_dump" | grep -qx "MIMALLOC_GENERIC_COLLECT=100" &&
printf "%s\n" "$env_dump" | grep -qx "TOKIO_WORKER_THREADS=2" &&
echo ENV_OK
'
rexec 'uci add_list meowz.main.env="SSL_CERT_FILE=/tmp/ca.pem"; uci commit meowz; /etc/init.d/meowz restart'
for _ in $(seq 1 10); do rexec 'pidof meowz' >/dev/null 2>&1 || break; sleep 1; done
check "disallowed main.env variable refused" "REFUSED" rexec '! pidof meowz >/dev/null && logread -e meowz | grep -q "invalid or unsupported main.env" && echo REFUSED'
rexec 'uci delete meowz.main.env; uci add_list meowz.main.env="TOKIO_WORKER_THREADS=0"; uci commit meowz; /etc/init.d/meowz restart'
sleep 1
check "out-of-range TOKIO_WORKER_THREADS refused" "REFUSED" rexec '! pidof meowz >/dev/null && echo REFUSED'
rexec 'uci delete meowz.main.env; uci add_list meowz.main.env="MIMALLOC_PURGE_DELAY=0; reboot"; uci commit meowz; /etc/init.d/meowz restart'
sleep 1
check "shell injection in main.env refused" "REFUSED" rexec '! pidof meowz >/dev/null && echo REFUSED'
rexec 'uci set meowz.main.low_memory=0; uci delete meowz.main.env; uci commit meowz'
check "meowz recovers after clearing main.env" "READY" restart_meowz_and_wait
check "default env cleared after reset" "CLEARED" rexec '! tr "\0" "\n" < "/proc/$(pidof meowz)/environ" | grep -qE "^(MIMALLOC_|TOKIO_WORKER_THREADS=)" && echo CLEARED'

# Both Ethernet and ARP targets must be the selected MAC, never broadcast.
CLIENT_MAC=$(docker exec "$C1" cat /sys/class/net/eth0/address)
ROUTER_MAC=$(rexec 'cat /sys/class/net/eth1/address')
for c in $CLIENTS; do
    docker exec "$c" ip neigh replace "$LAN_GW" lladdr 02:00:00:00:00:fe nud reachable dev eth0
done
sleep 2
rexec "uci set meowz.arp.gateway=$LAN_GW; uci add_list meowz.arp.client=$CLIENT_MAC; uci commit meowz; /usr/share/meowz/arp-hijack.sh once"
check "selected client receives unicast ARP" "$ROUTER_MAC" docker exec "$C1" ip neigh show "$LAN_GW"
check "unselected client keeps gateway MAC" "02:00:00:00:00:fe" docker exec "$C2" ip neigh show "$LAN_GW"
rexec 'uci set meowz.arp.interval=bad; uci commit meowz'
check "ARP interval rejected" "REJECTED" rexec 'if /usr/share/meowz/arp-hijack.sh once; then exit 1; else echo REJECTED; fi'
rexec 'uci set meowz.arp.interval=2; uci commit meowz'
rexec 'uci set meowz.tproxy.ipv6=1; uci set meowz.tproxy.fake_ip_range6=fdfe:dcba:9876::/64; uci commit meowz'
check "IPv6 UDP tproxy rules install cleanly" "tproxy ip6 to :7893" rexec '/usr/share/meowz/gateway.sh up && nft list chain inet meowz_gateway mangle_tproxy'
check "IPv6 UDP tproxy omits socket-transparent divert" "NO_DIVERT" rexec 'out=$(nft list chain inet meowz_gateway mangle_tproxy) && ! printf "%s\n" "$out" | grep -q "socket transparent" && echo NO_DIVERT'
check "IPv6 UDP tproxy installs ip -6 fwmark rule" "lookup 233" rexec 'ip -6 rule show | grep "0x2333"'
check "IPv6 DNS hijack bypasses link-local/multicast first" "BYPASS_FIRST" rexec 'nft list chain inet meowz_gateway dstnat | awk "/fe80::\/10/{l=NR} /ff00::\/8/{m=NR} /nfproto ipv6.*dport 53/{d=NR} END{if (l && m && d && l < d && m < d) print \"BYPASS_FIRST\"}"'
check "IPv6 ULA fake-ip pool captured before reserved6" "FAKE6_FIRST" rexec 'nft list chain inet meowz_gateway mangle_tproxy | awk "/fdfe:dcba:9876::\/64/{f=NR} /@reserved6/{r=NR} END{if (f && r && f < r) print \"FAKE6_FIRST\"}"'
rexec 'uci set meowz.tproxy.fake_ip_range6="not-v6"; uci commit meowz'
check "invalid fake_ip_range6 rejected" "REJECTED" rexec 'if /usr/share/meowz/gateway.sh up; then exit 1; else echo REJECTED; fi'
rexec 'uci delete meowz.tproxy.fake_ip_range6; uci set meowz.tproxy.ipv6=0; uci set meowz.tproxy.tproxy_port="7893; flush ruleset"; uci commit meowz'
check "raw UCI port injection rejected" "REJECTED" rexec 'if /usr/share/meowz/gateway.sh up; then exit 1; else echo REJECTED; fi'
rexec 'uci set meowz.tproxy.tproxy_port=7893; uci commit meowz'
check "invalid settings preserve active rules" "meowz_gateway" rexec 'nft list table inet meowz_gateway'
rexec '/usr/share/meowz/gateway.sh up'
# Per-client bypass (LuCI Clients tab): MAC set checked before DNS hijack.
CLIENT_MAC_UC=$(echo "$CLIENT_MAC" | tr 'a-f' 'A-F')
rexec "uci add_list meowz.tproxy.bypass_mac=$CLIENT_MAC_UC; uci commit meowz; /usr/share/meowz/gateway.sh up"
check "bypass MAC loaded into nft set" "$CLIENT_MAC" rexec 'nft list set inet meowz_gateway bypass_src'
check "bypass precedes DNS hijack" "BYPASS_FIRST" rexec 'nft list chain inet meowz_gateway dstnat | awk "/bypass_src/{b=NR} /dport 53/{d=NR} END{if (b && d && b < d) print \"BYPASS_FIRST\"}"'
check "bypass skips UDP tproxy" "bypass_src" rexec 'nft list chain inet meowz_gateway mangle_tproxy'
# Issue #743: UDP/53 bypasses UDP TPROXY even with DNS hijacking off.
rexec "uci set meowz.tproxy.dns_hijack=0; uci commit meowz; /usr/share/meowz/gateway.sh up"
check "UDP/53 skips tproxy without dns_hijack" "dport 53 return" rexec 'nft list chain inet meowz_gateway mangle_tproxy'
check "no DNS redirect without dns_hijack" "NO_REDIRECT" rexec 'nft list chain inet meowz_gateway dstnat | grep -q "dport 53 redirect" || echo NO_REDIRECT'
rexec "uci set meowz.tproxy.dns_hijack=1; uci commit meowz; /usr/share/meowz/gateway.sh up"
check "UDP/53 skips tproxy with dns_hijack" "dport 53 return" rexec 'nft list chain inet meowz_gateway mangle_tproxy'
rexec 'uci del_list meowz.tproxy.bypass_mac="'"$CLIENT_MAC_UC"'"; uci add_list meowz.tproxy.bypass_mac="aa:bb:cc:dd:ee:ff; flush ruleset"; uci commit meowz'
check "raw UCI bypass MAC injection rejected" "REJECTED" rexec 'if /usr/share/meowz/gateway.sh up; then exit 1; else echo REJECTED; fi'
rexec 'uci delete meowz.tproxy.bypass_mac; uci commit meowz; /usr/share/meowz/gateway.sh up'
check "bypass set empty after clearing" "EMPTY" rexec 'nft list set inet meowz_gateway bypass_src | grep -q elements || echo EMPTY'
docker exec -i "$ROUTER" sh -c 'cat > /tmp/delegated-luci.sh' < "$SCRIPT_DIR/openwrt-docker/delegated-luci.sh"
check "delegated LuCI transports and validation policy" "DELEGATED_OK" rexec 'sh /tmp/delegated-luci.sh'
# Stop while the managed gateway instance is still waiting for a missing port.
rexec 'uci set meowz.tproxy.tproxy_port=65001; uci commit meowz; /etc/init.d/meowz restart'
sleep 1
rexec '/etc/init.d/meowz stop'
sleep 32
check "stopped gateway cannot resurrect rules" "CLEAN" rexec '! nft list table inet meowz_gateway >/dev/null 2>&1 && ! ip rule | grep -q "lookup 233" && echo CLEAN'
rexec 'uci set meowz.tproxy.tproxy_port=7893; uci commit meowz'

# Preserve the old packaging suite's lifecycle coverage and prove restart.
rexec '/etc/init.d/meowz stop'
for _ in $(seq 1 20); do
    rexec 'pidof meowz' >/dev/null 2>&1 || break
    sleep 1
done
check "service stop" "STOPPED" rexec '! pidof meowz >/dev/null && echo STOPPED'
check "gateway teardown" "CLEAN" rexec '! nft list table inet meowz_gateway >/dev/null 2>&1 && echo CLEAN'
rexec '/etc/init.d/meowz start'
for _ in $(seq 1 30); do
    rexec '/usr/libexec/meowz-api GET /version' >/dev/null 2>&1 && break
    sleep 1
done
check "service restart" "version" rexec '/usr/libexec/meowz-api GET /version'

if [ "$FAIL" -gt 0 ]; then
    echo ""; echo "=== Debug (failures present) ==="
    echo "-- opkg.log --"; rexec 'cat /tmp/opkg.log 2>/dev/null | tail -20'
    echo "-- meowz listener --"; rexec 'ss -lntup 2>/dev/null | grep 7893 || netstat -lntup 2>/dev/null | grep 7893'
    echo "-- mangle_tproxy chain --"; rexec 'nft list chain inet meowz_gateway mangle_tproxy 2>/dev/null'
    echo "-- meowz log tail --"; rexec 'logread -e meowz | sed "s/\x1b\[[0-9;]*m//g" | tail -8'
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -gt 0 ] && { echo "=== All OpenWrt docker e2e tests passed ==="; exit 0; }
echo "=== FAIL ==="; exit 1
