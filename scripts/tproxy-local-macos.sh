#!/usr/bin/env bash
# tproxy-local-macos.sh — run meowz as a LOCAL transparent proxy for THIS host's
# own outbound traffic (macOS / pf).
#
# You do NOT install firewall rules yourself: meowz's built-in firewall loads a
# pf anchor (`com.apple/com.meowz.tproxy.<pid>.<seq>` — one per listener
# instance, rdr on lo0) when a tproxy listener is configured, and flushes it on
# exit. This wrapper runs meowz with such a config and confirms the anchor came
# up. To forward OTHER devices' traffic, use tproxy-gateway-macos.sh instead.
#
# NOTE: out of the box, interception covers only traffic that traverses lo0.
# To proxy this host's real outbound traffic you additionally load a manual
# `route-to lo0` anchor — recipe and limitations in docs/tproxy-macos.md.
#
# Usage:
#   sudo ./tproxy-local-macos.sh up [--config FILE] [--meowz PATH]
#   sudo ./tproxy-local-macos.sh down
#   sudo ./tproxy-local-macos.sh status
set -uo pipefail

STATE_DIR="${TMPDIR:-/tmp}/meowz-tproxy-local"
PIDF="$STATE_DIR/meowz.pid"
LOG="$STATE_DIR/meowz.log"
GENCFG="$STATE_DIR/meowz.yaml"
# meowz auto-loads one anchor per listener instance:
# com.apple/com.meowz.tproxy.<pid>.<seq>
MEOWZ="${MEOWZ:-meowz}"
CONFIG=""

die() { echo "error: $*" >&2; exit 2; }

cmd="${1:-}"; shift || true
while [ $# -gt 0 ]; do case "$1" in
  --config) CONFIG="$2"; shift 2;;
  --meowz)   MEOWZ="$2"; shift 2;;
  -h|--help) sed -n '2,24p' "$0"; exit 0;;
  *) die "unknown option: $1";;
esac; done

[ "$(uname)" = Darwin ] || die "this script is for macOS; use tproxy-local-linux.sh on Linux"

meowz_anchors() { pfctl -a com.apple -sAnchors 2>/dev/null | grep -oE 'com\.meowz\.tproxy[0-9.]*'; }
fw_present() {
  local a
  for a in $(meowz_anchors); do
    pfctl -a "com.apple/$a" -sn 2>/dev/null | grep -q rdr && return 0
  done
  return 1
}

case "$cmd" in
  down)
    [ -f "$PIDF" ] && kill "$(cat "$PIDF")" 2>/dev/null || true
    sleep 1
    if fw_present; then echo "warning: com.meowz.tproxy* anchors still present: $(meowz_anchors | tr '\n' ' ')"; else echo "stopped; pf anchor flushed"; fi
    rm -rf "$STATE_DIR"; exit 0;;
  status)
    if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then echo "meowz: running (pid $(cat "$PIDF"))"; else echo "meowz: not running"; fi
    if fw_present; then
      echo "firewall: meowz-managed anchors: $(meowz_anchors | tr '\n' ' ')"
      for a in $(meowz_anchors); do pfctl -a "com.apple/$a" -sn 2>/dev/null | sed 's/^/  /'; done
    else echo "firewall: absent"; fi
    exit 0;;
  up) ;;
  ""|-h|--help) sed -n '2,24p' "$0"; exit 0;;
  *) die "unknown command '$cmd' (use: up | down | status)";;
esac

[ "$(id -u)" = 0 ] || die "must run as root (pfctl)"
command -v "$MEOWZ" >/dev/null 2>&1 || die "meowz binary not found ($MEOWZ); pass --meowz PATH"
mkdir -p "$STATE_DIR"

if [ -n "$CONFIG" ]; then
  CFG="$CONFIG"
  echo "using config: $CFG"
else
  CFG="$GENCFG"
  cat > "$CFG" <<EOF
# Demo local-tproxy config (no real proxy — MATCH,DIRECT). Replace the proxies
# and rules with your own; keep \`tproxy-port\` to enable transparent proxy.
tproxy-port: 7893
routing-mark: 9527
mode: rule
log-level: info
dns: { enable: true, listen: "127.0.0.1:1053", enhanced-mode: normal, nameserver: ["1.1.1.1"] }
proxies: []
proxy-groups: []
rules: [ "MATCH,DIRECT" ]
EOF
  echo "using generated demo config: $CFG (MATCH,DIRECT — no real proxy)"
fi

"$MEOWZ" -f "$CFG" -t >/dev/null 2>&1 || die "config failed validation ($MEOWZ -f $CFG -t)"
grep -qE "^tproxy-port:|type: *tproxy" "$CFG" || echo "warning: config has no tproxy listener; meowz will not set up a redirect"

nohup "$MEOWZ" -f "$CFG" >"$LOG" 2>&1 &
echo $! > "$PIDF"

# Wait for the listener (first start may download geodata DBs).
for _ in $(seq 1 180); do
  grep -qE "TProxy listener.*started" "$LOG" 2>/dev/null && break
  kill -0 "$(cat "$PIDF")" 2>/dev/null || { echo "meowz exited early:"; tail -5 "$LOG"; exit 1; }
  sleep 0.5
done

if fw_present; then
  echo "local transparent proxy active — pf anchor(s) com.apple/com.meowz.tproxy.* loaded."
  echo "meowz pid $(cat "$PIDF"). (See the macOS-tproxy note above re: loopback-only.)"
  echo "stop with: sudo $0 down"
else
  echo "warning: meowz started but no com.meowz.tproxy* anchor is present; check $LOG"
  exit 1
fi
