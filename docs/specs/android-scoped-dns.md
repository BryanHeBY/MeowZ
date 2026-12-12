# Android scoped DNS host bridge, version 1

This opt-in MeowZ kernel interface is for a host adapter running alongside
the Android VPN. Build `meowz-ffi` with `scoped-dns-ffi` to include it.
Android Full includes the interface. An app opts in at runtime. The legacy ABI version,
capability bits, C headers and raw DNS override keep their existing contract.
The SDK and the Android app own the private transport, route authorization
and adapter. MeowZ owns the DNS policy order, DNS wire validation, request
lifetime and prevention of ordinary resolver fallback.

## Resolution order

1. MeowZ's explicit wire response rules and terminal hosts mappings take
   priority. For address queries a hosts alias redirects the lookup to its
   target, and the address reply uses the original question name. An
   explicit MeowZ nameserver policy is a terminal route for its matched
   name, including on timeout and negative answers.
2. Other captured IN queries ask the host for the current RTO ownership
   decision before looking at the ordinary cache, default Fake-IP or
   ordinary upstreams. MeowZ's internal address lookups also check scope
   before querying an ordinary upstream. If both address families are
   queried, both must report `UNOWNED` to use the ordinary path.
3. Only a successful and current `UNOWNED` decision permits the existing
   ordinary resolver, including its cache, Fake-IP and fallback settings.
   A verified private reply carries the exact DNS message, including valid
   NXDOMAIN and NODATA. MeowZ checks the response flag, opcode, ID and
   question. Private replies do not populate the ordinary cache.
4. Timeout, invalid or missing wire, mismatched origin, unavailable scope,
   admission limits and other authority errors are terminal. A current
   failed captured query receives SERVFAIL. A query from a retired route
   or network generation is discarded. Internal address lookups also
   fail if they cannot use the returned message, including truncated
   responses. The host can resolve a private transport's truncation using
   that same private transport.

An explicit MeowZ nameserver route is a user-authored exception to
ownership checking. Use such a route only for the domains it should own.
The interface governs DNS captured by MeowZ and its own resolver. App
traffic using its own encrypted DNS or a resolver outside the VPN needs
its own policy.

## Host integration

The ABI is defined in `crates/meowz-ffi/include/meowz_scoped_dns_ffi.h`.
An unconfigured app uses its normal start path and does not call the
scoped setter. For a profile requiring the capability, dynamically
resolve all five symbols and require version 1. If the symbols or an
authorized SDK scope are absent, report scoped DNS unavailable. With
the extension present, calling the scoped setter without both callbacks
latches the requirement and causes startup to return `MEOWZ_UNSUPPORTED`.
Startup also returns that status while no authorized epoch is active.

Use the existing engine context and physical network generation. Before
starting, register both callbacks and publish a live scope generation.
The app serializes grant, revocation, attachment and network changes on
the existing runtime/route owner. Each scope update strictly increases the
scope generation, even if the physical network has not changed. Revoke the
current scope when its authorization is lost. On network change, advance
the MeowZ network generation before installing any new scope. A new scope
can be published only after the new route and ownership are verified.
Shutdown and termination of the TUN attachment also retire pending work.

The attachment snapshots the authorized scope and network at creation. Its
input queue, TCP stack and reply path use that snapshot until teardown.
Revocation or a network change retires the attachment. If an available
grant is attempted while the previous attachment still exists, the call
returns `MEOWZ_REQUIRES_REATTACH` and leaves the proposed generation
unconsumed. Wait for the old attachment to stop, release it, then publish
the verified new grant and attach on the same VPN owner. Quiesce the host
packet producer first. A reused FD is drained before Ready and refused if
it cannot be quiesced within the bounded drain. Resume traffic after Ready.

The start callback copies the borrowed DNS query and promptly queues the
work or rejects it. MeowZ admits up to 16 in-flight host requests per
engine with the existing three-second DNS callback timeout. Cancel tells
the adapter to stop SDK work by request ID and scope generation. Complete
an accepted query at most once and release the token once after
completion or cancellation. The host serializes completion and release,
and releases a token even if its completion returns `MEOWZ_EXPIRED`.

For each query, the adapter binds the SDK decision to the exact name,
authorized runtime, scope generation and active protected route. For a
private reply it verifies the authorized resolver and response source,
and supplies the original DNS reply. If the private transport assigns a
different transaction ID, the adapter restores the caller's original ID
in its copy after verifying the transport reply. It preserves the rest
of the message. An error, an empty reply or
redacted reply data is insufficient to grant either `UNOWNED` or
`REPLY`. This MeowZ ABI does not define the SDK ABI.

## Isolated profile

Use the enabled built-in DNS resolver and a DNS stub on the embedded TUN
attachment with `MEOWZ_ATTACHMENT_DNS_HIJACK`. The ordinary pool and
explicit named routes use untagged numeric addresses. Bare IP addresses
and numeric IP and port pairs use UDP. The `udp://` and `tcp://` forms also
accept numeric addresses, with brackets for IPv6 when a port is supplied.
Hostnames, system DNS, encrypted upstreams, and proxy tags are rejected.
Omit the separate DNS listener or set `dns.listen: ""`. Raw DNS override,
alternate direct or proxy resolver paths, the full controller, and
proxy, provider or rule bootstrap remain unavailable. Restart the engine
for DNS configuration changes. These restrictions apply only when the
host requires scoped DNS.

## Optional local availability probe

The app may explicitly select `MEOWZ_ENGINE_SCOPED_DNS_STATUS` in
`meowz_engine_config.flags`. This value is exclusive of
`MEOWZ_ENGINE_CONTROLLER`. Reuse the existing port and credential fields
and obtain the bound port with `meowz_engine_get_controller_port` after
readiness. Supply a random bearer credential under the existing
32–256 character base64url contract. The listener binds to
`127.0.0.1` and serves `GET /scoped-dns/status` with the
`Authorization: Bearer <credential>` header. The sole response field is
`available`. A value of `true` reports a current local lease at the time
of the probe. A revoked, transitioning or stopping lease can report
`false`. The probe starts no DNS or SDK operation, extends no lease,
and ends with the engine. A sample of availability does not authorize
any subsequent request.

An app requiring the probe treats an unsupported flag or a failed
scoped startup as unavailable. The app must select the scoped profile
and provide both callbacks and a live epoch before startup. Use the
probe in place of the full controller readiness check on that app
path. The other controller routes and the dashboard are unavailable on
this listener. An app leaving the flag unset retains its existing startup
and controller behavior.

Kernel tests use synthetic authority outcomes and loopback ordinary DNS.
The C fixture drives the actual host ABI through the embedded TUN handler
using a Unix datagram pair. Android ELF checks establish build and ABI
properties. Same-VpnService behavior and real RTO protected DNS transport
require the SDK's callable ownership and wire-response contract.
