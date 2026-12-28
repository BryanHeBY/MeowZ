# Spec: Cargo feature flags + minimal-build size budget (M2)

Status: Draft (2026-04-18, updated with ADR-0007 decisions)
Owner: engineer-b
Tracks roadmap item: **M2** (Cargo feature flags, minimal-build)
Lane: engineer-b (footprint + infra chain)
ADR: [`docs/adr/0007-m2-footprint-budget.md`](../adr/0007-m2-footprint-budget.md)
Upstream reference: Go mihomo uses build tags; not directly applicable to Rust.
This is a MeowZ capability, not a parity feature.

## Motivation

`vision.md` §Goals item 3: "aggressive feature-gating so builds for embedded
targets (mipsel, aarch64 musl) stay small."

**Engineer-b finding:** `cargo build --no-default-features` currently produces
the same ~11 MB binary as the default build because SS, Direct, Reject, and
`hickory-server` are unconditionally compiled in (not behind any feature gate).
The actual work in M2.E is making these optional — the feature flag infra doesn't
exist yet.

### Regular-expression matching

The `minimal` binary keeps the same regex syntax, Unicode tables, look-around
support in provider filters and matching engines. It omits the optional
Aho-Corasick literal prefilter. Long alternations may therefore take longer
to match. Use `--no-default-features --features minimal,meowz-config/regex-perf`
to restore this optimization on a custom build. Both `full` and
`embedded-full` enable it.

The router bundle explicitly enables `dns-encrypted` for DoT and HTTP/1.1
DoH. This used to depend on feature unification through the config crate.
HTTP/2 and QUIC DNS still require their own features.

On `aarch64-unknown-linux-musl`, both full and minimal builds use BoringSSL's
`OPENSSL_SMALL` option to reduce the size of precomputed tables. This can
trade some handshake speed for space. Android and other targets retain the
library defaults.

## Feature flag taxonomy

### Protocol features (proposed; all default-on in the `full` bundle)

| Feature | Crate | What it gates |
|---------|-------|---------------|
| `ss` | `meowz-proxy` | Shadowsocks adapter + `shadowsocks` crate dep; carries no built-in SIP003 plugin transport — each is a per-plugin feature below |
| `ss-obfs` | `meowz-proxy` | Built-in `ss` plugin: simple-obfs HTTP/TLS wrap (`plugin: obfs`/`simple-obfs`, implies `ss` + `meowz-transport/simple-obfs`; in `default`/`full`/`minimal`) |
| `ss-v2ray-plugin` | `meowz-proxy` | Built-in `ss` plugin: v2ray-plugin WebSocket(+TLS) transport (`plugin: v2ray-plugin`, implies `ss`; in `default`/`full`, not `minimal`) |
| `shadow-tls` | `meowz-proxy` | Built-in `ss` plugin: shadow-tls v1/v2/v3 cover-TLS transport (implies `ss`; in `default`/`full`, not `minimal`) |
| `restls` | `meowz-proxy` | Built-in `ss` plugin: restls record-level TLS transport (implies `ss`; in `default`/`full`, not `minimal`) |
| `jls` | `meowz-proxy` | Built-in `ss` plugin: jls TLS 1.3 record transport (implies `ss`; in `default`/`full`, not `minimal`) |
| `gost-plugin` | `meowz-proxy` | Built-in `ss` plugin: gost-plugin WebSocket(+TLS/smux) transport (implies `ss` and `mux`; in `default`/`full`, not `minimal`) |
| `trojan` | `meowz-proxy` | Trojan adapter (TLS via `meowz-transport`'s `tls` layer) |
| `vless` | `meowz-proxy` | VLESS adapter (M1.B-2) |
| `http-outbound` | `meowz-proxy` | HTTP CONNECT outbound |
| `socks5-outbound` | `meowz-proxy` | SOCKS5 outbound |
| `load-balance` | `meowz-proxy` | Load-balance group |
| `relay` | `meowz-proxy` | Relay group |
| `public-suffix` | `meowz-proxy` | Public-suffix list (`psl`, ~500 KB) for load-balance `consistent-hashing` eTLD+1 keys; in `full`, not `minimal`, which keys on the last two labels |
| `adaptive` | `meowz-proxy` / `meowz-config` / `meowz-tunnel` / `meowz-api` | Connection-level adaptive load balancing (`type: load-balance`, `strategy: adaptive`), relay telemetry, light probes, and `/group/{name}/adaptive*` controller endpoints; in `default`/`full`, excluded from `minimal` |
| `wireguard` | `meowz-proxy` | WireGuard outbound (issue #899): vendored boringtun Noise (`meowz-wireguard`) + smoltcp userspace stack (`meowz-wgstack`) behind a pump-thread actor; implies `meowz-wireguard/wireguard-boring`; in `full`, not `minimal` |
| `masque` | `meowz-proxy` | Cloudflare WARP MASQUE outbound (`type: masque`, issue #1043): quiche HTTP/3 `cf-connect-ip` plus QUIC DATAGRAM over the shared `meowz-wgstack` smoltcp table; pulls quiche/BoringSSL and the custom-client-DCID wire-contract feature; in `full`, not `minimal` |
| `wireguard-boring` | `meowz-wireguard` | Session data-path AEAD on BoringSSL `AeadCtx` (key schedule once per session, platform assembly) instead of a per-packet RustCrypto cipher — the handshake stays on RustCrypto and wire bytes are identical. Implied by `wireguard` and `listener-wireguard`; a standalone `meowz-wireguard` build without it keeps the pure-RustCrypto session path |

The `ss` built-in-plugin contract is fully per-plugin: `ss-obfs` and
`ss-v2ray-plugin` joined the four heavier SIP003 transports as opt-in
features re-bundled into `default`/`full` (ADR-0007 2026-11-21 addendum —
the pair's ~19 KB of symbols tipped `minimal` past its 8 MiB aarch64-musl
cap; `ss-obfs` was later restored to `minimal`, while `ss-v2ray-plugin`
stays out alongside the heavier plugins). All built-in plugin names
(including `kcptun` and `ech-tls-tunnel`) stay *reserved* even when
compiled out — a `plugin:` line naming one keeps the node bound as an
unavailable placeholder (`meowz -t`, boot and provider refresh all read it
identically), and every dial through it fails with "not compiled into
this build; rebuild with `--features <name>`" instead of the node
silently dropping — and the name can never fall through to the external
SIP003 subprocess path. The SIP003 binary spelling `obfs-local` is the
one exception: it stays an external name, but a build without `ss-obfs`
answers it with the same feature-named error rather than spawning a
plugin binary the operator pruned.

### Transport features

| Feature | Crate | What it gates |
|---------|-------|---------------|
| `transport-tls` | `meowz-transport` | TLS layer (BoringSSL; `boring-tls` is a no-op alias) |
| `transport-ws` | `meowz-transport` | WebSocket layer |
| `transport-grpc` | `meowz-transport` | gRPC/gun layer |
| `transport-h2` | `meowz-transport` | H2 + HTTP-upgrade layers |

### Inbound features

| Feature | Crate | What it gates |
|---------|-------|---------------|
| `listener-http` | `meowz-listener` | HTTP proxy inbound |
| `listener-socks5` | `meowz-listener` | SOCKS5 inbound |
| `listener-tproxy` | `meowz-listener` | TProxy (nftables/pf); Linux/macOS only |
| `listener-mixed` | `meowz-listener` | Mixed (HTTP+SOCKS5) inbound |
| `listener-wireguard` | `meowz-listener` | WireGuard inbound responder (`listeners: - type: wireguard`): static multi-peer table on one UDP port, AnyIP smoltcp TCP termination, per-flow UDP dial; implies `meowz-wireguard/wireguard-boring`; in `full`, not `minimal` |

### DNS features

| Feature | Crate | What it gates |
|---------|-------|---------------|
| `dns-server` | `meowz-dns` | `hickory-server` DNS server dep (currently unconditional) |

### API features

| Feature | Crate | What it gates |
|---------|-------|---------------|
| `api-tls` | `meowz-api` | `external-controller-tls` HTTPS endpoint (issue #974): BoringSSL `SslAcceptor` + ephemeral RSA identity + handshake driver, plus axum's `http2` server (enabled only on meowz-api's axum edge so `minimal` never links h2 server code). In `full`/`default`, not `minimal` — a configured endpoint there parses as dead config and startup warns it is "not compiled into this build". Unix/pipe endpoints carry no feature |

### Convenience bundles (workspace root)

| Bundle | Includes |
|--------|---------|
| `full` (default) | all features above |
| `minimal` | `ss` + `ss-obfs`, `trojan`, `transport-tls`, `transport-ws`, `listener-mixed`, `dns-server`, `dns-encrypted` (DoT and HTTP/1.1 DoH) — REST API always included (not optional), but its HTTPS endpoint (`api-tls`) is not |

**ADR-0007 §1 defines `minimal` as `tls,ws,ss,trojan,api`** — the "minimum useful set
for a router operator." Dropping TLS would exclude SS+v2ray-plugin+TLS+ws, the
dominant modern transport pairing for ~95% of router users. Do NOT remove `transport-tls`
or `transport-ws` from the minimal bundle to chase a smaller binary; revisit in M3
after profiling real operator usage.

## Load-bearing deps that must become conditional

Engineer-b found these are currently unconditional but must be feature-gated to
achieve the size budget:

| Dep | Currently in | Proposal |
|-----|-------------|---------|
| `shadowsocks` crate | `meowz-proxy/Cargo.toml` unconditional | gate on `ss` feature |
| `hickory-server` | `meowz-dns/Cargo.toml` unconditional | gate on `dns-server` feature; `minimal` includes it |
| Direct + Reject adapters | compiled unconditionally | leave unconditional — they are load-bearing stubs with near-zero size |

Direct and Reject have negligible binary contribution; do not add feature-gating
overhead for them.

## Size budget

Per ADR-0007 §2 (confirmed). Target = stripped binary, no UPX, `minimal` feature set:

| Target | Default build | Minimal build | Gate |
|--------|--------------|---------------|------|
| `aarch64-unknown-linux-musl` | ≤ 20 MiB | ≤ 8.5 MiB | **hard** — release fails if exceeded |
| `mipsel-unknown-linux-musl` | ≤ 20 MiB | ≤ 7 MiB | **soft** — release emits warning, does not fail |
| `x86_64-unknown-linux-musl` | ≤ 20 MiB | not gated | informational only |

**Budget rationale (ADR-0007 §2):**
- mipsel 7 MiB: common legacy mipsel router flash is 16 MiB with ~6–8 MiB free
  after OpenWRT base; 7 MiB fits with overlayfs + config + logs.
- aarch64 8.5 MiB: ~8% codegen headroom vs mipsel; aarch64 routers have ≥ 64 MiB
  storage. Raised from 8 MiB by the ADR-0007 2026-11-30 addendum (the
  `dns.respect-rules` amendment); ADR-0007 §2 carries the live value.
- Default 16–20 MiB: no hard cap on full builds today; track via informational step.

**Step 0 prerequisite (ADR-0007 §Migration step 0):** these budgets are only
meaningful after engineer-b completes the feature-gating work that makes `ss`,
`trojan`, `transport-tls`, `transport-ws`, `hickory-server` conditional. Do NOT
add the CI size-check step until the gating compiles without errors — a 11 MiB
"minimal" build that ignores features is a false gate.

**Downward amendments** are welcome: if the real post-gating measurement on the
reference host is below budget (e.g., 6.2 MiB mipsel), open a one-paragraph
amendment PR to tighten the cap. We commit to the upper bound now; tightening
costs nothing.

Measure with:

```bash
cargo zigbuild --release --no-default-features --features minimal \
  --target aarch64-unknown-linux-musl --bin meowz
llvm-strip target/aarch64-unknown-linux-musl/release/meowz
ls -lh target/aarch64-unknown-linux-musl/release/meowz
```

Use `cargo bloat --release --crates` to identify the largest contributors if the
budget is missed.

## Release CI integration

- Add a `minimal-size-check` step to `release.yml` after the existing build step:
  build with `--no-default-features --features minimal`, strip, measure size, fail
  if over budget.
- See `ci-quality-gates.md` §Release matrix expansion for the mipsel-musl target
  addition.

## Divergences from upstream

None — new capability.

## Acceptance criteria

1. `cargo build --no-default-features --features minimal --target aarch64-unknown-linux-musl`
   compiles without errors.
2. Stripped minimal binary for `aarch64-musl` is ≤ 8.5 MiB (hard gate — CI fails if exceeded; ADR-0007 §2 carries the live value).
3. Stripped minimal binary for `mipsel-musl` is ≤ 7 MiB (soft gate — CI emits warning, does not fail).
4. `cargo test --lib` passes for both `full` (default) and `minimal` feature sets.
5. `cargo hack --feature-powerset check` passes for `meowz-proxy`,
   `meowz-transport`, `meowz-listener`, and `meowz-dns` (wired in ci-quality-gates.md).
6. Binary sizes documented in `docs/benchmarks/binary-size.md`.
7. Step 0 prerequisite satisfied: `--no-default-features --features minimal` produces a
   meaningfully smaller binary than default before any CI gate is added.

## Implementation checklist (engineer-b handoff)

- [ ] Audit `meowz-proxy/Cargo.toml`: add feature gates for `ss`, `trojan`, `vless`,
      `http-outbound`, `socks5-outbound`, `load-balance`, `relay`.
- [ ] Audit `meowz-transport/Cargo.toml`: add `transport-*` feature gates.
- [ ] Audit `meowz-listener/Cargo.toml`: add `listener-*` feature gates.
- [ ] Audit `meowz-dns/Cargo.toml`: gate `hickory-server` dep on `dns-server` feature.
- [ ] Define `full` (default) and `minimal` bundle features at workspace root
      (`Cargo.toml` `[features]` table).
- [ ] Update `meowz/src/main.rs`: conditionally register only enabled adapters
      and listeners using `#[cfg(feature = "...")]`.
- [ ] Add `minimal-size-check` step to `release.yml` (parameterize budget from
      env var so architect-2's numbers can be dropped in without spec edit).
- [ ] Measure stripped sizes for both targets; document in `docs/benchmarks/binary-size.md`.
- [ ] **Wait for architect-2 Task #25** before hard-coding size thresholds in CI.
