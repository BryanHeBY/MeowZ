# MeowZ C host library

The Android Full ZIP contains `include/meowz_ffi.h`,
`include/meowz_zerotier.h` and `jniLibs/<abi>/libmeowz_ffi.so` for
arm64-v8a, armeabi-v7a, x86_64 and x86. Builds target API 24. Link the JNI shim
against the matching ZIP headers, pin its Release SHA-256, check
`meowz_abi_version()` and use `manifest.json` to verify the artifact.

The generic C ABI is version 2.0. Call
`meowz_engine_set_connection_owner_lookup` when the library advertises
`MEOWZ_CAP_CONNECTION_OWNER`. The separately versioned ZeroTier table is v1.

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

The portable packet attachment accepts and drains raw IP packets in batches.
Each queue holds at most 64 packets. `meowz_packets_arm` checks and arms
readiness under the queue lock. Process ready bits returned by the call
immediately. The callback handles bits that become ready later. The v1
packet descriptor layout is fixed.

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

- To replace DNS policy, supply the YAML contents of the `dns` block and the
  expected DNS revision. After the candidate validates, the accepted policy
  is published to the running engine. Keep the listener and fake-IP pool
  configuration stable during hot updates. Exiting fake-IP mode keeps the
  old mappings available for reverse lookup while the engine is running.
- To change forwarding policy, submit the settings for the same Attachment
  with its expected revision. DNS capture changes apply to new TCP flows and
  UDP DNS queries. The configured stub stays available. Changes to the device
  addresses, prefixes, MTU or DNS stub return `MEOWZ_REQUIRES_REATTACH`.
- On physical network change, select the new host socket binding first and
  then use `meowz_engine_network_changed` to retire old DNS requests and reset
  old sessions and pools. Report the same generation to the ZeroTier
  adapter in combination mode. The engine call is synchronous. The adapter
  exposes its applied socket generation separately through status.

The engine can use physical-network hostname callbacks while YAML DNS is
disabled. The host owns each accepted completion token independently of
the engine. A late completion can receive `MEOWZ_EXPIRED` and release the token.

## ZeroTier combination mode

Resolve `meowz_zerotier_api_v1()` from the Full library. Create one node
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

`update` accepts a JSON patch with any of `forwarding`, `routes`, `app_mode`,
`packages` and `allow_fallback`. A single call can change both routes and
app policy. `get_status` reports the current revision and network state.
A policy change retires queued overlay packets and reply flows from the
previous version. MeowZ flows can continue. Previously protected overlay
destinations stay protected after a route is withdrawn. Explicitly setting
`allow_fallback` permits the app's eligible traffic to fall back to MeowZ,
subject to its proxy filter. Android owns changes to which apps the VPN captures.
