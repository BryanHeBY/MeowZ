# MeowZ C host library

The Android Full ZIP contains `include/meowz_ffi.h` and `jniLibs/<abi>/libmeowz_ffi.so`
for arm64-v8a, armeabi-v7a, x86_64 and x86. Android builds target API 24. The JNI
shim links against this library using the header from the same ZIP. Check the
Release SHA-256, `meowz_abi_version()` and the capabilities used by the shim.

## Android host sequence

1. Provide the engine with YAML, a private data directory, a socket-protection
   callback and a generated controller credential if the app uses the REST
   API. The controller binds only to IPv4 loopback. After readiness, obtain its
   actual port with `meowz_engine_get_controller_port`.
2. Establish the VPN in the Android app. Pass the raw IP TUN fd, assigned
   CIDRs, MTU and DNS capture setting to `meowz_attachment_from_fd`. The app
   owns the original fd and its routes. The native library owns a duplicate.
3. Pass the optional ZeroTier settings JSON on attachment creation and
   provide the package lookup callback if the overlay uses app filters. The
   adapter uses the Android VPN address `172.19.0.1/30` and DNS stub
   `172.19.0.2`. The ZeroTier worker owns the node, uses the same
   VPN-protection callback and stores its state and status under the engine
   data directory's `zerotier/` subdirectory. The native adapter is based on `meowz-android` commit
   `aff6dce71b97097a9350ebb1d1a3b0e3b605974a`.
4. To replace the TUN, request attachment stop, wait for acknowledgement,
   then destroy it. The controller remains available on the same port. Engine
   stop also stops the active attachment. After a wait timeout, keep the handle
   and callback context alive and wait again. Release child handles before
   destroying the engine.

When the app supplies physical-network DNS callbacks, the engine uses them for
hostname lookups with YAML DNS disabled. Pass a monotonically increasing
network generation on a network change. A DNS completion token is owned by the
host separately from the engine. Late completions can release their tokens
after receiving `MEOWZ_EXPIRED`.

## Other hosts

The portable attachment accepts and drains raw IP packets in batches. Each
queue holds at most 64 packets. `meowz_packets_arm` checks and arms readiness
under the queue lock. Process ready bits returned by the call immediately;
the callback handles bits that become ready later. The descriptor layout is
fixed by the C ABI. Native binaries for other platforms are built separately
from the Android Full ZIP.
