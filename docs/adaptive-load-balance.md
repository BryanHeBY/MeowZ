# Adaptive load balancing

Use `type: load-balance` with `strategy: adaptive` to distribute new TCP
connections and UDP sessions across proxy members. The `adaptive` Cargo
feature is enabled by default and included in all `full`/release builds
(excluded only from `minimal` or `--no-default-features` builds). The selected
path carries the whole connection or session. Several parallel connections can
use separate paths and share their aggregate capacity. A single connection uses
the bandwidth of its selected path.

```yaml
proxy-groups:
  - name: Smart
    type: load-balance
    strategy: adaptive
    proxies: [low-latency, high-capacity, reserve]
    url: https://www.gstatic.com/generate_204
    expected-status: 204
    interval: 600
    lazy: true
    adaptive:
      member-weights:
        low-latency: 2
        high-capacity: 1
      latency-weight: 70
      bandwidth-weight: 30
      max-attempts: 2
      hedge: auto
      metered-probes: false

rules:
  - MATCH,Smart
```

Replace the member names with configured outbounds, or use `use:` to
include proxy-provider members. Use transport outbounds as members. Keep
control actions such as REJECT and REMATCH in the routing rules. Define providers' own `health-check`
settings separately. Turn those checks off if this group should own
automatic probing for the same nodes.

When `strategy` is omitted, `load-balance` selects `round-robin`.
`consistent-hashing` is available for traffic that needs a stable exit
for a destination. All settings below apply to `strategy: adaptive`.

| Field | Default | Behavior |
| --- | --- | --- |
| `url` | `https://www.gstatic.com/generate_204` | Light HTTP HEAD health probe target. |
| `expected-status` | `204` | Accepted response code or code ranges. |
| `interval` | `600` | Minimum interval in seconds for periodic sampling. `0` turns periodic probing off. |
| `lazy` | `true` | Skip idle rounds until the group receives a new user dial. |
| `adaptive.member-weights` | `1` per member | Positive integer multipliers keyed by final member name. Omitted members keep weight `1`. |
| `adaptive.latency-weight` | `60` | Relative preference for low setup latency. |
| `adaptive.bandwidth-weight` | `40` | Relative preference for observed application throughput. Either preference can be zero. Their sum must be positive. |
| `adaptive.max-attempts` | `2` | Total number of distinct member attempts per connection or session. Range `1`–`4`. All attempts share the outbound's five-second dial deadline. |
| `adaptive.hedge` | `auto` | On a host-reported unmetered network, a slow TCP dial on the default outbound path can start one backup dial on the same network. `off` always dials serially. |
| `adaptive.metered-probes` | `false` | Host-reported metered networks skip automatic HTTP probes by default. |

### Selection and recovery

Let `α = latency-weight / (latency-weight + bandwidth-weight)`.
The scheduler draws from the candidates in proportion to their scores.

```text
score = member weight × stability factor × health factor × load factor
      × delay factor^α × throughput factor^(1−α)
```

Delay and throughput factors are normalized against the median of currently
measured available members in the group (falling back to 100 ms and 100 Mbps
when no member has a sample yet) and are limited to the range 0.25–4. Missing
or expired measurements keep a neutral factor of 1. Effective latency combines
the smoothed delay with half of its observed jitter (`latency + 0.5 × jitter`).
Warm multiplexed stream opens (such as Hysteria2 `fast-open`) do not overwrite
setup latency; TCP first-byte response time (TTFB) updates latency and jitter
instead.

Recent stability tracks a time-decayed success ratio (3-minute half-life) and
enters the score as `reliability²`, so flapping paths stay throttled and paths
exiting cooldown ramp back up gradually via slow start. The load factor counts
pending dials plus a mild damping term for active flows (`1 + 0.1 × active`).
A failed outbound attempt (including protocol-level TLS/QUIC/DNS failures)
moves the same new connection on to a different member if the deadline allows
it. Definite proxy transport failures enter cooldown immediately; repeated
timeouts, protocol faults, or consecutive zero-reply post-dial relay failures
also enter cooldown. After cooldown a single recovery attempt is admitted per
transport, and if every member is cooled at once, one in-flight recovery trial
is admitted on the soonest-expiring path. When an outer `fallback` or
`url-test` group probes an adaptive group, the probe fails over across members
so one broken member does not mark the whole group dead.

The scheduler uses cold dials and TCP TTFB for latency, and active transfer
windows (excluding keep-alive idle gaps longer than one second) for passive
throughput. Short flows are skipped. Live connections and per-proxy byte totals
use the winning member. The traffic ledger groups the TCP flow under its
adaptive policy. Observed throughput is sensitive to application demand and
remote server limits. An established connection or UDP flow keeps its chosen
path. UDP protocols that return a local association before the peer responds
can only report reachability failures they detect during setup.

Each named member has its own measurements. Where supported, define
separate members with `interface-name` to schedule across separately
bound interfaces. On embedded mobile platforms the host still controls
which underlying network an outbound socket uses. A route or network
reset drops measurements for the retired path generation.

For Hysteria2 servers that expose multiple UDP ports on the same backend,
configure the ports that the server actually forwards in `ports`. The
outbound can move QUIC recovery packets to another configured port when
replies stall. This recovery uses the existing socket and runs independently
of `hop-interval`. Once a recovery hop has occurred without receiving a new
ACK, subsequent recovery PTOs switch on a single timeout instead of waiting
for two, and recently stalled ports are briefly quarantined (120 s) while
other ports are available. Regular rotation also skips the current port when
an alternative exists. A `dialer-proxy` association is bound to one server
port, so port hopping is available on direct Hysteria2 outbounds.

`hop-race: true` on a Hysteria2 node allows one recovery packet to use two
ports on the same server (excluding both the new primary and the just-stalled
port when three or more ports are configured). A QUIC reply that acknowledges
new data selects the candidate port. Normal rotation, idle connections and
single-port nodes use just one port. Racing defaults on for desktop and off
for Android and iOS. Set `hop-race: false` to use a single port per recovery
attempt.

### Inspecting adaptive state

> **Experimental API**: The `/group/{name}/adaptive*` controller endpoints and
> their JSON schemas are experimental and not guaranteed to remain stable
> across releases.

Send `GET /group/{name}/adaptive` to the authenticated controller to inspect
the scheduler's live per-member state in a single consistent snapshot: top-level
`weightsRevision`, network policy, and per-member effective `weight`, YAML
`baselineWeight`, `weightSource` (`"yaml"` or `"runtime"`), TCP/UDP availability, scores and normalized
shares (`score`, `share`, `udpScore`, `udpShare`), smoothed latency/jitter and
sample ages (`latencyMs`, `jitterMs`, `latencyAgeMs`, `probeDelayMs`,
`probeDelayAgeMs`, `throughputMbps`, `throughputAgeMs`, `udpLatencyMs`),
recent reliability, recent failures (`failures`, `udpFailures`), pending dials,
active flows, and remaining cooldown time.

### Hot-updating member weights

> **Experimental API**: This endpoint and its request/response schema are not
> guaranteed to remain stable across releases.

Send `PATCH /group/{name}/adaptive/weights` to the authenticated controller to
adjust one or more logical members' weights in the same group as a single
atomic transaction. First read `weightsRevision` from `GET /group/{name}/adaptive`
and pass it back as `expectedRevision`:

```json
{
  "expectedRevision": "<revision-from-get>",
  "patches": [
    { "member": "low-latency", "weight": 3 },
    { "member": "high-capacity", "weight": 1 },
    { "member": "reserve", "weight": null }
  ]
}
```

- `patches` must be non-empty, with each `member` appearing at most once. To
  update a single member, pass a 1-element array.
- `weight` is required on every entry: pass an integer in `1..=65535` to set a
  runtime override, or explicit `null` to clear any override and restore the
  YAML baseline (default `1`). Omitting `weight`, passing floats/strings, or
  sending unknown fields fails JSON extraction (`422`).
- Validation is all-or-nothing: any invalid weight (`400`), duplicate member
  (`400`), missing member (`404`), stale/rebuilt `expectedRevision` (`409`), or
  ambiguous member name shared by distinct proxies (`409`) rejects the entire
  batch with zero partial updates.
- On success (`200 OK`), the response returns the new `weightsRevision` and the
  effective weights in request order. `weightsRevision` advances once if any
  effective weight changed, or stays unchanged on a no-op batch.
- Established TCP connections, UDP sessions, and already-started dials keep
  their chosen path or initial weight snapshot; new dials started after the
  commit observe the full new weight snapshot. Cooled members can also be
  reweighted without clearing their measurements or cooldown state.
- Runtime overrides live in memory: provider member refreshes retain overrides
  by logical name, warm routing rebuilds (`Tunnel::update_routing`) carry
  overrides whose member stays uniquely present with the same YAML baseline,
  and full cold config reloads (`PUT /configs`) or restarts reset to YAML.
- To roll back a batch, send another `PATCH` with the latest `weightsRevision`
  setting each affected member back to its previous weight or `null`.

### Battery settings for hosts

An authenticated controller client may send
`PUT /group/{name}/adaptive/network` with one of the following states.

| State | Behavior |
| --- | --- |
| `unknown` | Default. Serial failover. Embedded Android and iOS skip automatic light probes until the host reports a network state. |
| `unmetered` | Permit light probes and the configured same-network TCP hedge. |
| `metered` | Use serial failover and honor `metered-probes`. |
| `suspended` | Pause automatic probes and speculative dials. Real traffic still uses the scheduler. |

Send a JSON body such as `{"network":"metered"}`. Report the state again
after replacing the group's configuration. The scheduler probes at most
one member per round, and concurrent adaptive groups share one probe
slot. Probes read a bounded status line and do not run bandwidth
tests.

### On-demand speed tests

Send `POST /group/{name}/adaptive/speed-test` to the authenticated
controller. Pick a member and measurement endpoint explicitly.

```json
{
  "member": "high-capacity",
  "direction": "download",
  "url": "https://speed.example.net/test.bin",
  "max_bytes": 1048576,
  "timeout_ms": 5000
}
```

Downloads expect a successful unencoded HTTP response. For `upload`, the
endpoint accepts an HTTP POST and returns 2xx after consuming the entire
body. The default limits are 1 MiB of application payload and five seconds,
with ceilings of 32 MiB and 20 seconds. DNS, TCP, TLS and HTTP framing use
additional bytes. The response reports payload bytes, setup time,
transfer time, the estimated Mbps, and whether the sample was applied.
By default, `apply` is `true`. Samples of at least 256 KiB over at least
200 ms update the member's throughput estimate for future connections.
Set `apply: false` to see the measurement without updating that estimate.
Use `DELETE /group/{name}/adaptive/speed-test` to cancel an active test.
Manual tests share a single controller slot. To measure multiple members,
clients can read `members` from the adaptive status and call the speed
test endpoint once per member in sequence.
