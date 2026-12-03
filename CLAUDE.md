# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

MeowZ is a Rust implementation of the [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta) proxy kernel. It provides rule-based tunneling with support for multiple proxy protocols (Shadowsocks, Trojan, Direct, Reject), transparent proxy (nftables/pf), DNS with snooping (IP→domain reverse table), and a REST API for runtime control. Licensed under MIT.

## Build Commands

```bash
# Build (requires Rust 1.91+ via workspace rust-version; the checkout
# resolves the pinned channel in rust-toolchain.toml automatically)
cargo build --release

# Run with config
./target/release/meowz -f config.yaml

# Test config validity
./target/release/meowz -f config.yaml -t

# Control the running meowz over its REST API (`meowz-cli --help`); it finds
# the meowz running as this user through the file meowz publishes at startup
./target/release/meowz-cli status

# Run all unit tests
cargo test --lib

# Run specific integration/test suites
cargo test --test rules_test           # 100 rule matching tests
cargo test --test trojan_integration   # embedded mock server, no external deps
cargo test --test shadowsocks_integration  # requires ssserver (see below)
bash tests/test_tproxy_docker.sh             # Docker-based tproxy e2e tests

# Install ssserver for SS integration tests
cargo install shadowsocks-rust --features "stream-cipher aead-cipher-2022" --locked

# Run tests for a single crate
cargo test -p meowz-dns --lib

# Lint
cargo clippy --all-targets
```

## Architecture

```
Listeners (HTTP/SOCKS5/Mixed/TProxy/TUN/WireGuard/AnyTLS/VLESS)
        |
        v
    Tunnel (routing engine)  <-->  DNS Resolver (Snooping/Cache/FakeIP)
        |                                   ^
    Rule Matching Engine                    |
        |                            DNS Server (:1053)
        v
  Proxy Adapters / Groups  --->  Transport (TLS/WS/gRPC/H2/ECH)  --->  Remote
        ^
        |  (periodic probes)
  Health Check Task

  REST API + Web UI (Axum)  --->  Runtime control
  Subscription Refresh      --->  Auto-update proxy lists
```

### Workspace Crates

The workspace has 17 crates (see also [ADR-0009](docs/adr/0009-cleanup-scope.md) for crate-boundary policy):

| Crate | Purpose |
|-------|---------|
| `meowz-common` | Core traits and types (`ProxyAdapter`, `Rule`, `Metadata`, `ConnContext`) — the "contracts" crate |
| `meowz-trie` | Domain trie for efficient pattern matching |
| `meowz-anytls` | Vendored fork of `anytls-rs` (lib name `meowz_anytls`); MIT-licensed, in-tree to provide `Stream::close()` (see [#262](https://github.com/madeye/meow-rs/issues/262)). Pulled in only by `meowz-proxy`'s opt-in `anytls` feature |
| `meowz-lwip` | Vendored fork of `lwip` (madeye/lwip); MIT/Apache-2.0 bindings over BSD-3 lwIP C sources, in-tree because crates.io forbids `git` deps. Lib name `lwip`; pulled in only by `meowz-listener`'s `listener-tun` feature |
| `meowz-wireguard` | Vendored fork of `boringtun` 0.7.1 (BSD-3, Cloudflare): `noise/` + serialization only, `ring` patched onto workspace RustCrypto crates — see `PATCHES.md` for the replay list. Pulled in by `meowz-proxy`'s opt-in `wireguard` feature and `meowz-listener`'s `listener-wireguard` |
| `meowz-wgstack` | Shared smoltcp/Tokio plumbing for WireGuard adapters/listeners (channel-backed smoltcp `Device`, per-conn `WgStream` AsyncRead/AsyncWrite shim, queue/buffer constants, endpoint `SO_RCVBUF` enlarger); consumed by `meowz-proxy`'s opt-in `wireguard` feature and the WG inbound listener |
| `meowz-transport` | Composable stream-transport layers (TLS, WebSocket, gRPC, HTTP/2, HTTP Upgrade) — protocol-agnostic, no dep on other MeowZ crates (see [ADR-0001](docs/adr/0001-meowz-transport-crate.md)) |
| `meowz-proxy` | Proxy protocol implementations (SS, Trojan, VLESS, Direct, Reject), groups (Selector, URLTest, Fallback, LoadBalance, Relay), and health probing |
| `meowz-rules` | Rule matching engine and parser (domain, IP-CIDR, GeoIP, process, logic composition) |
| `meowz-dns` | DNS resolver, cache, DNS snooping (IP→domain reverse table), UDP server |
| `meowz-tunnel` | Core routing engine: TCP/UDP relay, rule matching dispatch, connection statistics |
| `meowz-listener` | Inbound protocol handlers (Mixed/HTTP/SOCKS5/TProxy, plus TUN behind `listener-tun`, WireGuard behind `listener-wireguard`, AnyTLS behind `listener-anytls`, and the VLESS Vision/REALITY server behind `listener-vless`) |
| `meowz-config` | YAML configuration parsing into typed structs |
| `meowz-api` | REST API server (Axum) for proxies, rules, connections, configs, traffic, DNS query |
| `meowz` | CLI entry point (`main.rs`) — wires config → tunnel → listeners → DNS → API → health checks → subscription refresh |
| `meowz-cli` | `meowz-cli` binary: controls a running meowz over its REST API (plain HTTP client; of the engine crates it links only `meowz-common`, for `controller_file`, the 0600 file meowz writes once its `external-controller` is bound and meowz-cli reads to find it with no options); ships its agent skill at `skills/meowz-cli/SKILL.md`, which the desktop release archives carry as `skills/meowz-cli/` (`desktop: true` in `build.yml`). Unpublished: the crates.io name belongs to an unrelated crate |
| `meowz-bench` | Standalone benchmark binary (throughput, latency, connection-rate, DNS, memory, binary-size, config-reload, idle/steady footprint, proxied-outbound via sing-box) |

### Startup Flow

`meowz/src/main.rs` → parse CLI args → `meowz_config::load_config()` → create `Tunnel` → spawn health checks for fallback/url-test groups → spawn DNS server, API server, and every configured listener (Mixed/SOCKS/HTTP/TProxy/TUN plus feature-gated server inbounds) as tokio tasks → await SIGINT/SIGTERM.

### Transparent-proxy gateway

The built-in TProxy listener firewall (`meowz-listener/src/tproxy/firewall.rs`) is `output`-chain/REDIRECT-based and only covers the **host's own** traffic — it is *not* a forwarding LAN gateway. To proxy *other* devices' traffic you add prerouting rules + a DNS hijack yourself. Helper scripts automate this: `scripts/tproxy-gateway-linux.sh` (nftables) and `scripts/tproxy-gateway-macos.sh` (pf, experimental). Full setup, DNS-mode (fake-ip vs redir-host) trade-offs, and systemd wiring are in [docs/tproxy-gateway.md](docs/tproxy-gateway.md). macOS *local* tproxy (managed pf anchor + manual `route-to lo0` for real outbound traffic, IPv4 TCP only) is documented in [docs/tproxy-macos.md](docs/tproxy-macos.md). Note: the top-level `tproxy-port` hard-binds `127.0.0.1`; a gateway must declare the listener via `listeners:` with a non-loopback `listen`.

A `tproxy` listener can opt into **UDP TPROXY** (`udp: true`, Linux only, requires `firewall: false` since the deployer owns the per-family `prerouting` TPROXY rules + policy routing): `meowz-listener/src/tproxy/udp.rs` recovers the original destination via the per-family `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR` cmsg, keys flows on `(client, orig_dst)` — so fake-IP replies keep the fake-IP source identity — and replies from per-destination transparent sockets in the matching family. IPv4 and unscoped, non-link-local IPv6 listens are supported; `listen: "::"` binds one UDP socket per family. `udp-timeout` bounds idle flows; `max-connections` bounds flow count (`0` = unlimited). A `listeners:` tproxy entry also accepts `firewall: false` (issue #563) to delegate all rule management to an external system — meowz installs/probes/removes nothing and only accepts the REDIRECT'd TCP.

### TUN inbound (Windows transparent proxy)

The `tun:` config section (issue #326, feature `listener-tun`, in the `full` bundle) provides transparent proxying via an L3 device — the only transparent option on Windows, also usable on Linux/macOS. Implementation: `meowz-listener/src/tun/` (tun-rs device + lwIP userspace stack + route_manager auto-route). On Windows the device is Wintun (`wintun.dll` sidecar or the official DLL embedded in the binary). `auto-route: true` (the default; `global` is an alias) captures everything the host sends on Linux/macOS/Windows, with meowz's own sockets bound to the physical interface against loops (`OutboundBinding`); on Linux the device's default routes sit in a table of their own behind policy rules that only take the host's own unsourced flows (`tun/policy_route.rs`, priorities 9200-9205), so replies to accepted connections and forwarded traffic keep the main table, elsewhere (and on a kernel without policy routing) split `/1` routes go in the main table. `auto-route: fake-ip` routes only the fake-ip range, loop-free by construction but blind to IP literals. `dns-hijack` defaults on (`[]` turns it off). TCP accept is post-handshake; a flow then gets a 200 ms sniff window for the client's first bytes (the relay prefix) — silence dials with an empty prefix (server-first protocols, #695), while EOF/RST inside the window drops the flow before `handle_tcp`; UDP is one packet-level netstack socket demuxed by a listener-owned flow table (per-flow tasks mirroring the SOCKS5-UDP routing, idle-evicted after `udp-timeout`); `dns-hijack` answers UDP :53 via `DnsServer::handle_query`. Setup guide: [docs/tun.md](docs/tun.md).

### WireGuard inbound (responder listener)

`listeners: - type: wireguard` (feature `listener-wireguard`, in `full`, never `minimal`) makes meowz a static multi-peer WireGuard *server* — "a TUN carried over WireGuard". Implementation: `meowz-listener/src/wireguard/` (`mod.rs` socket + spec, `peer.rs`/`demux.rs` peer table + dispatch, `actor.rs` the single-threaded wire loop + smoltcp AnyIP stack + listen pool, `inner_udp.rs` the per-flow UDP path). One UDP socket per listener; handshake-init datagrams dispatch on the anonymous-decrypted static pubkey, everything else on `receiver_idx >> 8` (each peer's `Tunn` owns a disjoint index namespace). The listener-level `RateLimiter` verifies mac1/cookies before any per-peer work; peers roam only on ACL-admitted inner packets; `allowed-ips` is the inner-source ACL. Inner TCP terminates in a lazy 64-entry smoltcp listen pool and routes through `route_inbound_tcp` (with the shared `stream_sniff` window); inner UDP goes through `TunnelInner::dial_udp` keyed on `(peer, inner src, inner dst)`. `metadata.type` reports `"wireguard"`. Docs: [docs/wireguard.md](docs/wireguard.md), spec [docs/specs/proxy-wireguard-server.md](docs/specs/proxy-wireguard-server.md).

### VLESS Vision inbound (TLS/REALITY server listener)

`listeners: - type: vless` (feature `listener-vless`, in `full`, never `minimal`) terminates XTLS `xtls-rprx-vision` servers over standard TLS 1.3 or REALITY. Implementation: `meowz-listener/src/vless.rs` owns multi-address accept, the shared 15 s handshake deadline, connection caps, cover dialing/self-loop defense and `IN-USER` metadata; `meowz-proxy/src/vless/` owns the bounded request decoder and Vision server codec; `meowz-listener/src/vless_xudp.rs` owns XUDP control/data-plane sessions; `meowz-transport/src/reality_server.rs` and `tls/server.rs` own the outer handshakes. Every address binds atomically on one listener instance. REALITY unauthenticated traffic is transparently relayed to fixed `reality-config.dest` (256 handshake slots, 64 cover slots, 3 s cover dial); authenticated flows never dial the cover. Metadata uses `ConnType::Vless`, matchable by `IN-TYPE,VLESS` as well as `IN-NAME`/`IN-PORT`/`IN-USER` or listener override. Spec: [docs/specs/listener-vless.md](docs/specs/listener-vless.md).

### Key Patterns

- **`ProxyAdapter` trait** (`meowz-common/src/adapter.rs`) — all proxy protocols implement this async trait for TCP connect and UDP relay
- **`Rule` trait** (`meowz-common/src/rule.rs`) — all rule types implement this for matching against `Metadata`
- **Proxy groups** (`meowz-proxy/src/group/`) — Selector, URLTest, Fallback wrap multiple adapters with selection strategies
- **Tunnel** (`meowz-tunnel/src/tunnel.rs`) — central `Arc`-shared routing engine; holds proxies, rules, DNS resolver, connection stats
- **Logbook** (`meowz-common/src/logbook/`) — persistent record of notable engine events (`GET /logbook`), an SQLite database behind the `logbook` feature (`rusqlite`, bundled except on iOS/tvOS, which link the system libsqlite3; in `full`, not `minimal`, where `disabled.rs` stands in); producers call `logbook::event(kind, level, message).subject(..).record()`, a no-op when none is installed. New kinds go in `logbook::kind` and the [ADR-0014](docs/adr/0014-logbook.md) table; never record traffic destinations, and reference rules by index
- **Traffic ledger** (`meowz-common/src/traffic_ledger/`) — per-day bytes and connections by host (registrable domain), leaf policy and interface label, kept 62 days in `<home>/traffic/traffic.db` (`GET|DELETE /traffic/ledger`, [ADR-0015](docs/adr/0015-traffic-ledger.md)); behind the `traffic-ledger` feature (in `full`, not `minimal`). The relay path never touches it: a flow's `ConnCounters` carry a `LedgerTag`, and the tunnel (a `traffic_ledger::Source`) settles live flows every minute and at close. Unlike the logbook it records destinations, deliberately

### Adding New Proxy Protocols

1. Implement `ProxyAdapter` trait in a new file under `meowz-proxy/src/`
2. Add the adapter type variant to `AdapterType` enum in `meowz-common/src/adapter_type.rs`
3. Register parsing in `meowz-config/src/lib.rs` proxy config section

### Adding New Rule Types

1. Implement `Rule` trait in `meowz-rules/src/`
2. Add the rule type variant to `RuleType` enum in `meowz-common/src/rule.rs`
3. Register parsing in `meowz-rules/src/parser.rs`

## Lint Policy

Workspace-wide clippy lints are declared in the root `Cargo.toml` `[workspace.lints.clippy]` table; every member crate opts in via `[lints] workspace = true`. See [ADR-0010](docs/adr/0010-m1-hygiene-and-gates.md) for the full rationale and [ADR-0010 Addendum A](docs/adr/0010-m1-hygiene-and-gates-addendum.md) for the allocation-focused additions.

Curated lint set (all `warn` unless noted):

**Readability / style** — `uninlined_format_args`, `redundant_closure`, `redundant_closure_for_method_calls`, `redundant_clone`, `cloned_instead_of_copied`, `manual_let_else`, `map_unwrap_or`, `semicolon_if_nothing_returned`, `explicit_iter_loop`, `needless_pass_by_value`, `match_same_arms`, `if_not_else`, `unnecessary_wraps`

**Allocation / footprint** (addendum A1, feeds M2 baseline) — `clone_on_ref_ptr`, `needless_collect`, `format_push_string`, `string_add`, `useless_format`, `large_enum_variant`, `large_types_passed_by_value`, `unnecessary_box_returns`, `vec_init_then_push`

Explicitly suppressed workspace-wide (too noisy without benefit): `module_name_repetitions`, `struct_excessive_bools`, `too_many_lines`, `missing_errors_doc`, `missing_panics_doc`.

When a specific site cannot be fixed cleanly, use `#[allow(clippy::lint_name, reason = "…")]` inline — no silent allows.

## Development and verification

Follow [AGENTS.md](AGENTS.md) for project guidance and
[CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow. Use the pinned
toolchain and choose local checks for the affected crates, features, and
integration paths. [Test CI](.github/workflows/test.yml) owns the full matrix
and the exact commands for its platform and protocol harnesses.

## Architecture Invariants

See [the ADRs](docs/adr/) for architectural decisions and current contracts.
Measure changes that affect hot paths, representation, or binary footprint
with the relevant benchmark. In particular, preserve the relay allocation
invariant in [ADR-0008](docs/adr/0008-m2-allocator-audit.md) and the binary
budgets enforced in CI under [ADR-0007](docs/adr/0007-m2-footprint-budget.md).

### Rule-engine footprint (docs/benchmarks/rule-engine-footprint-2026-09.md)

The rule matching module is sized for large rule-sets on small devices; keep these properties when touching it:

- **Sealed `DomainTrie`** (`crates/meowz-trie/src/trie.rs`) is a flat breadth-first arena: 8 B per node, one deduplicated `.`-terminated label arena, four heap allocations total. Do not reintroduce per-node heap objects; rule-set / geosite / domain-index tries must be sealed after build.
- **IP range matching** (`crates/meowz-rules/src/ip_set.rs`) is `IpRangeSet`: sorted coalesced intervals, 8 B per IPv4 interval. GEOIP / IP-ASN / ipcidr rule-sets share one `Arc<IpRangeSet>` per country / ASN / provider. Do not add the `iprange` crate back.
- **Rules own one heap block each**: adapter names are interned `Arc<str>` (`crates/meowz-rules/src/adapter.rs`), payloads are inline `SmolStr`.
- **Compiled IR slots** stay at ≤ 40 B / `RuleOp` ≤ 24 B (unit test `compiled_slot_stays_compact` in `rule_ir.rs`); a hit borrows the payload from the source rule rather than copying it into the slot.
- **`.mrs` loaders stream** from the zstd decoder into the set builders; never materialise a `Vec<String>` of every entry on the load path.

Measure before/after with the opt-in harnesses when touching any of the above:

```bash
cargo test -p meowz-rules --test footprint_test --release -- --ignored --nocapture
cargo test -p meowz-tunnel --test rule_ir_synthetic_footprint --release -- --ignored --nocapture
```

### Benchmark baselines (docs/benchmarks/)

See [docs/benchmarks/index.md](docs/benchmarks/index.md) for a collated table of M2 deltas and pointers to all baseline documents. The full M2 exit gauntlet results live in `docs/benchmarks/m2-exit-summary.md` (produced by QA at M2 close).

## Key Dependencies

- **Async runtime**: tokio (multi-threaded)
- **Proxy protocols**: `shadowsocks` crate for SS; TLS for Trojan/VLESS/VMess/HTTP/SOCKS5 goes through `meowz_transport::tls::TlsLayer`
- **TLS/crypto backend**: BoringSSL is the single crypto library. `meowz-transport`'s `tls` feature *is* BoringSSL (`boring`/`tokio-boring`; `boring-tls` is a no-op alias); health probes, the internal HTTP fetcher (`meowz-config/src/internal_http.rs`, which replaced `reqwest`), DoT/DoH, and the vendored anytls client (via its `TlsConnect` hook) all reuse the same `TlsLayer`. Hysteria2's QUIC uses `quiche` with the `boringssl-boring-crate` feature, so it links the SAME vendored BoringSSL — no rustls, no second crypto lib. **`boring`, `tokio-boring` and `boring-sys` are bumped together** (workspace table, currently 5.2): quiche 0.30+ accepts `boring >=4.19,<6` and detects the major via `DEP_BORINGSSL_VERSION_MAJOR`, so a single `links = "boringssl"` copy is shared; a stale `boring-sys` pin is a second `links` package and cargo refuses to resolve. rustls survives only as a dev-dependency for the loopback TLS test servers. `boring-sys` needs cmake + a C++ compiler on every build
- **DNS**: `hickory-resolver`/`hickory-server`/`hickory-proto`
- **Web framework**: axum + tower
- **GeoIP**: `maxminddb`
- **Logbook storage**: `rusqlite` with `bundled` (SQLite compiled in) on every target but iOS/tvOS, which link the system libsqlite3 to spare the size-capped Network Extension (embedders pass `-lsqlite3`); optional behind meowz-common's `logbook` feature; `minimal` leaves it out (ADR-0007)
