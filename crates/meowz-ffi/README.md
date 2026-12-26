# MeowZ C host library

The Android Full ZIP contains `include/meowz_ffi.h`,
`include/meowz_zerotier.h` and `jniLibs/<abi>/libmeowz_ffi.so` for
arm64-v8a, armeabi-v7a, x86_64 and x86. Builds target API 24. Link the JNI shim
against the matching ZIP headers, pin its Release SHA-256, check
`meowz_abi_version()` and use `manifest.json` to verify the artifact.

The generic C ABI is version 1.0. Call
`meowz_engine_set_connection_owner_lookup` when the library advertises
`MEOWZ_CAP_CONNECTION_OWNER`. Hosts can use the engine and TUN APIs on
their own or opt into the separately versioned ZeroTier adapter (v1).

## Engine and TUN

1. Create the engine with YAML, a private data directory, socket protection
   and a generated credential if the app uses the loopback controller. After
   readiness, get the bound port with `meowz_engine_get_controller_port`.
2. For MeowZ-only mode, pass the host's raw IP TUN fd to
   `meowz_attachment_from_fd`. Set the assigned CIDRs, MTU and DNS capture
   policy. A fixed DNS stub can be specified independently of capturing all
   traffic to port 53. The native attachment owns a duplicate of the host fd.
3. To hand the fd between modes or replace the TUN, request attachment stop,
   wait for acknowledgement, then destroy the attachment. The controller
   stays on the same port. The host retains the original fd and routes.
   Keep the attachment's callbacks and context alive through the terminal
   stop result. After a timeout, wait again. Engine stop also stops the
   active attachment. Release child handles before destroying the engine.

`meowz_config_validate` checks YAML and local resources while another engine
is serving. The engine data directory is the resource root for relative rule
files, provider caches and saved selections. Each provider family can hold
startup for up to three seconds. Delayed providers continue loading after
readiness and can be queried with `meowz_engine_get_provider_states`. Startup
and forwarding errors are available through the diagnostic functions.

Hosts can opt into a second loopback controller with
`meowz_engine_set_dashboard_controller` before start. Keep the generated
internal token for app requests. Use the profile's separate nonempty token for
the Dashboard and obtain its port with
`meowz_engine_get_dashboard_controller_port` after readiness. Both configured
ports are bound before either starts serving. Waiting for the engine to stop
also retires HTTP and WebSocket connections on both endpoints.

The portable packet attachment accepts and drains raw IP packets in batches.
Each queue holds at most 64 packets. `meowz_packets_arm` checks and arms
readiness under the queue lock. Process ready bits returned by the call
immediately. The callback handles bits that become ready later. The v1
packet descriptor layout is fixed.

Use `accepted` as the length of the copied prefix, including on
`MEOWZ_WOULD_BLOCK`. Retry only the remainder after writable readiness.
Acceptance confirms queueing only. Record delivery at the receiving end.
On `MEOWZ_BUFFER_TOO_SMALL`, consume the `written` prefix, grow the next
buffer to its reported `len` and retry. Retired DNS replies are discarded
before copying. Once forwarding exits, packet calls return `MEOWZ_CLOSED`
even while the exit callback runs. Continue waiting for a terminal
`meowz_attachment_wait_stopped` result before releasing callback state.
`MEOWZ_TIMEOUT` leaves the attachment handle live.

## Connection ownership

Register the optional owner lookup after Engine creation and before start.
It receives the original TCP or UDP socket tuple for each new TUN flow,
including the MeowZ path in combination mode. On Android, the JNI host can
query the owning UID and return its primary package as the process name.
Those fields feed UID and PROCESS-NAME rules and connection metadata. Desktop
hosts can also return a process path. Leave unsupported fields empty.

Both `strict` and `always` attribute embedded flows before routing, matching
the existing Android behavior. `off` skips the host lookup. An unavailable
owner, timeout, or exhausted lookup budget is treated as unknown. The host
should keep callback state valid through engine stop, including across
TUN replacements, and return promptly. Android can omit the callback when
the VPN service or platform owner lookup is unavailable.

The ZeroTier adapter's package-list callback continues to supply all
packages of a shared UID for its own filtering.

## Runtime changes

- Prepare a DNS candidate with the current revision and the YAML contents of
  the `dns` block. Commit it with an optional storage callback, then release
  the candidate. A stale candidate or failed persistence leaves the current
  resolver active. Read the redacted effective policy with
  `meowz_engine_get_dns_state`. Compatible changes retain fake-IP and valid
  real-IP reverse mappings. A pool change requires stopping and rebuilding the
  attachment around the new routes.
- Use `meowz_config_validate_ex` for a structure-only import check or an
  offline effective-config check with the chosen DNS validation flags. Set
  the same DNS flags before engine start. Strict GeoIP requires valid Country
  data when the config explicitly enables the fallback gate. A host may
  retain a snapshot from `meowz_fallback_geoip_create` for profile changes
  and rollback across engine restarts. Strict tagged-proxy checks report an
  unavailable target separately from a target that lacks UDP support.
  Use the primary-only check for an app-authored primary pool if other pools
  and policies come from the profile. Use `meowz_engine_prepare_dns_ex` when
  switching between app-authored and inherited DNS on a running engine.
  Both controller endpoints preserve the active DNS proxy checks and GeoIP
  reader when rebuilding routes. The host retains ownership of its DNS
  listener and TUN attachment throughout the edit.
- `meowz_dns_candidate_get_details` and `meowz_engine_get_dns_details` expose
  the selected upstream pools and egress types. An empty explicit bootstrap
  list still allows the kernel to use its default bootstrap behavior. Hosts
  keep their own DNS display mode, profile identity and storage.
- To change forwarding policy, submit the settings for the same Attachment
  with its expected revision. DNS capture changes apply to new TCP flows and
  UDP DNS queries. `MEOWZ_ATTACHMENT_BLOCK_UDP_443` filters app traffic before
  proxy routing. Changes to the device addresses, prefixes, MTU or DNS stub
  return `MEOWZ_REQUIRES_REATTACH`. The host sets the attachment IPv6 prefix
  independently of the DNS AAAA policy.
- On physical network change, select the new host socket binding first and
  then use `meowz_engine_network_changed` to retire old DNS requests and reset
  old sessions and pools. Report the same generation to the ZeroTier
  adapter in combination mode. The engine call is synchronous. The adapter
  exposes its applied socket generation separately through status.

The engine can use physical-network hostname and raw DNS callbacks while YAML
DNS is disabled. A captured stub uses the raw callback or replies SERVFAIL.
The host selects the physical network for those requests. A DNS revision,
network change or attachment stop retires in-flight and queued TUN replies.
The host owns each accepted completion token independently of the engine. A
late completion can receive `MEOWZ_EXPIRED` and release the token.

## Diagnostics and history

The authenticated controller exposes live logs, logbook, traffic statistics
and the ledger. When the configuration enables persistence, the engine
flushes records on stop. Supply the platform's network label and UTC offset
with `meowz_engine_set_traffic_context`. Hosts can use
`meowz_engine_record_network_change` with the last applied generation to
record a `network.change` entry with structured details. The independent
history readers work with the same data directory after the VPN disconnects.
Use the running engine's authenticated controller to clear live history.
A logbook DELETE returning HTTP 503 has no confirmed durable result. A
pending database transaction may still complete, so read back after
recovery. Offline Rust callers of `logbook::clear_at` must wait until
the writer releases its lock if they get `WouldBlock`.

DNS validation reports an invalid endpoint's position and reason without
including the invalid URL or its query parameters.

The probe API runs HTTP GET, UDP latency, STUN NAT and bounded bandwidth
measurements through a named outbound or the engine's current routing.
Probe handles support bounded waits and cancellation. The engine and
attachment remain usable during a measurement.

## ZeroTier combination mode

The adapter manages the ZeroTier node outside the core engine and attaches
to the engine for proxy forwarding. To opt in, resolve
`meowz_zerotier_api_v1()` from the Full library. Create one node
using the adapter JSON, a private node directory, and Android protection
and optional package lookup callbacks. The adapter protects every socket
using those callbacks and stores state and status under the node directory.
Keep its callback context alive through node destruction.

Use the table's `attach_fd` with the same engine in combination mode. The
adapter owns the TUN packet pumps and feeds the same bounded packet queues
used by the portable attachment. This adapter uses the Android VPN address
`172.19.0.1/30` and DNS stub `172.19.0.2`. The node and membership can
survive TUN recreation. Stop and acknowledge the attachment before joining
another mode. After detaching, destroy the node before replacing its identity.

`update` accepts a single revisioned JSON patch for both app filters,
routes, the MeowZ and ZeroTier forwarding switches, and fallback policy.
The adapter retires old packets and paths before forwarding again over the
same attachment. Previously protected destinations stay protected after a
route is withdrawn. An explicit `allow_fallback` permits eligible traffic
to fall back to MeowZ. With `allow_direct` and a registered host callback,
explicitly excluded apps can use the host's protected direct path. The host
owns the networking, DNS, and lockdown checks for that path.

Use `{"route_mode":"managed"}` to restore network-managed routes on the same
node. An explicit empty route list withdraws the current allowlist. The
`allow_system_dns` patch option hands captured Overlay stub queries to the
same protected direct callback when the known owner is excluded by both app
filters. The host resolves them on the chosen physical network and returns an
IP reply using the supplied epoch. It must still enforce VPN lockdown.
Check the extension table size before calling `validate_moon`, which returns
the World ID for a structurally valid Moon with valid public root identities.
Import storage and trust decisions belong to the host.

Use `network_changed_with_routes` to submit fresh physical LAN prefixes
with the network generation. Overlay forwarding resumes after the node
rebinds and checks for conflicts. Check the table's `struct_size` before
using the appended entries. Android owns the system VPN capture rules.
