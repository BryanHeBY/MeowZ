#!/usr/bin/env bash
# tproxy-local-linux.sh — run meowz as a LOCAL transparent proxy for THIS host's
# own outbound traffic (Linux / nftables).
#
# Unlike a gateway, you do NOT install firewall rules yourself: meowz's built-in
# firewall creates an `output`-chain nft REDIRECT (per-instance table
# `inet meowz_tproxy_<pid>_<seq>`) for a tproxy listener with `firewall: true`
# (the default for explicit `listeners:` entries), and removes it on exit.
# This wrapper just runs meowz with such a config and confirms the firewall came
# up. To forward OTHER devices' traffic, use tproxy-gateway-linux.sh instead.
# Note: the top-level `tproxy-port` shorthand on Linux is real TPROXY (rules
# owned by the deployer), not the managed output-chain REDIRECT.
#
# Usage:
#   sudo ./tproxy-local-linux.sh up [--config FILE] [--meowz PATH]
#   sudo ./tproxy-local-linux.sh down
#   sudo ./tproxy-local-linux.sh status
#
# With no --config a minimal demo config (explicit managed tproxy listener +
# MATCH,DIRECT) is used: it proves interception works but does not proxy
# anywhere. Supply your own config (with proxies + rules + a tproxy listener)
# for real use.
set -uo pipefail

STATE_DIR="/run/meowz-tproxy-local"
[ -w /run ] 2>/dev/null || STATE_DIR="${TMPDIR:-/tmp}/meowz-tproxy-local"
PIDF="$STATE_DIR/meowz.pid"
LOG="$STATE_DIR/meowz.log"
GENCFG="$STATE_DIR/meowz.yaml"
# meowz auto-creates one table per listener instance: meowz_tproxy_<pid>_<seq>.
MEOWZ="${MEOWZ:-meowz}"
CONFIG=""

die() { echo "error: $*" >&2; exit 2; }

cmd="${1:-}"; shift || true
while [ $# -gt 0 ]; do case "$1" in
  --config) CONFIG="$2"; shift 2;;
  --meowz)   MEOWZ="$2"; shift 2;;
  -h|--help) sed -n '2,21p' "$0"; exit 0;;
  *) die "unknown option: $1";;
esac; done

fw_tables() { nft list tables 2>/dev/null | awk '$2=="inet" && $3 ~ /^meowz_tproxy/ {print $3}'; }
fw_present() { [ -n "$(fw_tables)" ]; }

case "$cmd" in
  down)
    [ -f "$PIDF" ] && kill "$(cat "$PIDF")" 2>/dev/null || true
    sleep 1
    if fw_present; then echo "warning: meowz_tproxy* tables still present: $(fw_tables | tr '\n' ' ')"; else echo "stopped; firewall removed"; fi
    rm -rf "$STATE_DIR"; exit 0;;
  status)
    if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then echo "meowz: running (pid $(cat "$PIDF"))"; else echo "meowz: not running"; fi
    if fw_present; then
      echo "firewall: meowz-managed tables: $(fw_tables | tr '\n' ' ')"
      for t in $(fw_tables); do nft list table inet "$t" 2>/dev/null | sed 's/^/  /'; done
    else echo "firewall: absent"; fi
    exit 0;;
  up) ;;
  ""|-h|--help) sed -n '2,21p' "$0"; exit 0;;
  *) die "unknown command '$cmd' (use: up | down | status)";;
esac

[ "$(id -u)" = 0 ] || die "must run as root (nftables)"
command -v nft >/dev/null || die "nft (nftables) not found"
command -v "$MEOWZ" >/dev/null 2>&1 || die "meowz binary not found ($MEOWZ); pass --meowz PATH"
mkdir -p "$STATE_DIR"

if [ -n "$CONFIG" ]; then
  CFG="$CONFIG"
  echo "using config: $CFG"
else
  CFG="$GENCFG"
  cat > "$CFG" <<EOF
# Demo local-tproxy config (no real proxy — MATCH,DIRECT). Replace the proxies
# and rules with your own; an explicit tproxy listener with firewall: true lets
# meowz manage the output-chain redirect.
listeners:
  - name: tproxy-local
    type: tproxy
    listen: 127.0.0.1
    port: 7893
    firewall: true
    transparent: false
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
grep -qE "type: *tproxy" "$CFG" || echo "warning: config has no explicit managed tproxy listener; meowz will not set up a managed redirect (Linux top-level tproxy-port is real TPROXY with deployer-owned rules; use listeners: type: tproxy with firewall: true for managed rules)"

echo "note: the output-chain redirect captures this host's own new outbound TCP;"
echo "      existing connections (including a remote SSH session managing this)"
echo "      may reset as it activates."

nohup "$MEOWZ" -f "$CFG" >"$LOG" 2>&1 &
echo $! > "$PIDF"

# Wait for the listener (first start may download geodata DBs).
for _ in $(seq 1 180); do
  grep -qE "TProxy listener.*started" "$LOG" 2>/dev/null && break
  kill -0 "$(cat "$PIDF")" 2>/dev/null || { echo "meowz exited early:"; tail -5 "$LOG"; exit 1; }
  sleep 0.5
done

if fw_present; then
  echo "local transparent proxy active — this host's own outbound TCP is intercepted."
  echo "meowz pid $(cat "$PIDF"); firewall: table(s) inet $(fw_tables | tr '\n' ' ')"
  echo "stop with: sudo $0 down"
else
  echo "warning: meowz started but no meowz_tproxy* table is present; check $LOG"
  exit 1
fi
