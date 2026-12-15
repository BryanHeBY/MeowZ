#!/usr/bin/env bash
# Smoke-test the C interface with a Unix datagram pair in place of Android TUN.
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cargo build --locked -p meowz-ffi --features full
target_dir=$(realpath "${CARGO_TARGET_DIR:-target}")/debug
cc -std=c11 -pthread -Wall -Wextra -Werror -I crates/meowz-ffi/include \
  crates/meowz-ffi/tests/host_smoke.c -L "$target_dir" "-Wl,-rpath,$target_dir" \
  -lmeowz_ffi -o "$work/host-smoke"
mkdir -p "$work/data"
"$work/host-smoke" "$work/data"

cargo build --locked -p meowz-ffi --features full,scoped-dns-ffi
cargo test --locked -p meowz-ffi --features full,scoped-dns-ffi --lib scoped_dns::tests::
mkdir -p "$work/unconfigured" "$work/scoped"
"$work/host-smoke" "$work/unconfigured"
cc -std=c11 -Wall -Wextra -Werror -I crates/meowz-ffi/include \
  crates/meowz-ffi/tests/scoped_dns_host.c -L "$target_dir" "-Wl,-rpath,$target_dir" \
  -lmeowz_ffi -o "$work/scoped-dns-host"
"$work/scoped-dns-host" "$work/scoped"
