# TPROXY policy ownership on Linux and Android

This contract applies to `meowz_listener::tproxy::TproxyFirewall` with the
`listener-tproxy` feature. The host supplies the plan, including its interface
filters, marks, routing table and rule priority. No Android app, module or
device-specific allocation is assumed. The C ABI, packet marking masks and
the fields of `TproxyFirewallPlan` are unchanged.

## Host migration

Call `TProxyListener::prepare` with the bound TCP address before directing
traffic to the listener. A UDP preflight does not reserve the port. On
failure, follow `Error::source()` and downcast to `std::io::Error`. Only
`ErrorKind::AddrInUse` indicates a late port conflict (for example, HTTP
409 `port_in_use` in a host API). Preserve `PermissionDenied` and
`AddrNotAvailable` as separate failures. No message parsing is required.
Failed dual-stack preparation drops both UDP sockets. The TCP listener
remains the caller's responsibility.

Keep one guard per running plan. Programs using `apply`, `update` and
`teardown` can continue to use these methods. Plain `apply` records ownership
only in memory. The old `cleanup_stale(table, priority, mark)` still validates
its arguments, but now returns `Unsupported` on valid input without modifying
any objects. Remove unconditional calls to it, including uninstall and
idle-mode hooks. Never treat that error as evidence of successful cleanup.

For restart recovery, have the privileged host process choose a stable
absolute path in a trusted, private, owner-controlled directory. Use the same
path for competing instances and keep the directory and its ancestors safe
from replacement. The guard creates a 0600 file and holds an exclusive file
lock until successful teardown or process exit. The file must have a single
link, be owned by the effective user and grant no group/other access. Keep it
out of backups. Do not copy, truncate, rename, rotate, edit or unlink it.

```rust
use meowz_listener::tproxy::{
    FirewallBackendPreference, TproxyFirewall, TproxyFirewallPlan,
};
use std::{io, path::Path};

fn start(plan: TproxyFirewallPlan, path: &Path) -> io::Result<TproxyFirewall> {
    // Call only when recovering the prior session. A live owner's lock
    // or an invalid record is a hard stop. Missing file on first use is OK.
    if path.try_exists()? {
        TproxyFirewall::cleanup_stale_with_journal(path)?;
    }
    TproxyFirewall::apply_with_journal(
        plan, FirewallBackendPreference::AutoNftFirst, path,
    )
}
```

Use the same network namespace throughout. The journal checks the boot ID,
network namespace inode and file identity. A locked journal means the owner
may still be active. Reject mismatched, torn or pending records and ask the
operator to reconcile the actual objects in that namespace. An interrupted
create with no acknowledged receipt cannot be safely recovered by guessing.
An empty file has no outstanding receipts. After a reboot, use a new private
boot-specific path if the previous namespace no longer exists. On first
migration, stop the previous version using its own live guard. Investigate
any unlabelled legacy objects manually before reusing the table.

* Stop by calling `guard.teardown()` explicitly. Keep the guard and retry
  a failed stop. Once stopping begins, updates are rejected. A successful
  stop is idempotent. Drop offers a final best effort only.
* When apply itself fails, inspect the returned `io::Error`. If
  `err.get_mut().and_then(|e| e.downcast_mut::<TproxyRollbackError>())`
  yields a handle, call `retry_cleanup()` on it before dropping the error.
  The type is exported from `meowz_listener::tproxy`. On restart use the
  journal. Do not fall back to an untracked installation on any failure.
* Reapply after a clean stop to change marks, route parameters, families or
  endpoints. A dynamic update checks the current lease first. If reverting
  the first backend after a second-backend failure also fails, stop and
  recover before applying a new plan.

## Ownership boundaries

Reserve an unused table and rule priority per active address family. A table
with *any* route, an existing rule referencing it, or a conflicting priority
causes rejection. Even identical resources and EEXIST do not confer ownership.
Only successful exclusive-create ACKs set the per-family route and rule bits.
The route metric carries a fresh generation. The rule and route also carry a
nonzero protocol discriminator. These are distinct from the packet marks.
The kernel must expose FRA_PROTOCOL. An unsupported kernel fails closed.

Teardown stops marking before withdrawing rules, then removes local routes.
A fresh dump must confirm the generation and exact selectors, including
attributes that a kernel delete might otherwise treat as wildcards.
Ambiguous dumps, ownership changes and backend errors leave cleanup pending.
An incomplete dump is never treated as absence. A lost create ACK gives no
delete authority. Retry checks for absence before withdrawing dependencies.
If the firewall tool exits without reporting a verdict, keep the pending
journal and check the namespace before any further action. The two firewall backends
require unique instance names and object markers. nftables checks a marker
chain in the same transaction. iptables requires comment matching, -S and
restore --test/--noflush, and removes individual rules without flushing
shared chains. Name, PID and executable-name sweeps are not recovery proof.

The file lock coordinates cooperating owners. Linux does not offer a single
compare-and-delete transaction spanning routing, policy rules, nftables and
iptables. A privileged writer that copies all selectors and ownership tags
or races the final check cannot be reliably distinguished. Reserve the table
and priority exclusively and serialize changes by other managers as well.

## Verification

Run `cargo test --locked -p meowz-listener --lib tproxy::dual_firewall`
for deterministic transport faults and file-lock tests. The existing
`bash tests/test_tproxy_docker.sh` integration job runs one isolated,
loopback-only namespace per backend. The helper refuses to use the container's
initial namespace. It does not install a host service or send test traffic.
