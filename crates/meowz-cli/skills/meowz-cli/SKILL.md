---
name: meowz-cli
description: Inspect and control a running MeowZ engine from the shell with meowz-cli. Use when the user asks why traffic goes where it goes, which node a proxy group uses, to switch a group's node or the routing mode, to look at or close connections, to test node delays, to query or flush DNS, to update providers or subscriptions, to read the logbook or follow the log, or to reload the config.
license: MIT
compatibility: Controller commands need a running meowz with external-controller. Local certificate and script tests use the sibling meowz executable.
---

# meowz-cli

`meowz-cli` talks to a running meowz over its REST API (the `external-controller`).
Local MITM CA commands and script tests also work offline.
`meowz-cli --help` and `meowz-cli <command> --help` list every option.

If `meowz-cli` is not on PATH, use the one that ships with this skill, two
directories above its folder: `<dir>/meowz-cli` (`meowz-cli.exe` on Windows)
beside `<dir>/skills/meowz-cli/`. The folder may be a link; go up from its
real path (`cd <folder> && pwd -P`), not from the link.

## Local MITM certificate

Use the trusted local profile and the same path spelling and home directory as the daemon.
Generate writes the Base64 PKCS#12 and passphrase directly to `mitm.ca-p12` and `mitm.ca-passphrase`.
Keep the profile and its backup private. Reload the edited profile.
Only install when the user asks to change local trust. The public PEM can also be used with curl.

```bash
meowz-cli -f ./config.yaml mitm generate
meowz-cli -f config.yaml mitm -d /etc/meowz export meowz.crt
meowz-cli -f ./config.yaml mitm install
```

## Connecting

MeowZ serves the API only when its config sets `external-controller`. Once the
API is up, MeowZ writes its address and secret to a file that only the user
MeowZ runs as can read. On that machine, as that user, meowz-cli needs no
options, whoever started MeowZ: a service, a terminal, or a desktop GUI that
passed the secret on MeowZ's command line.

meowz-cli finds the controller in this order:

1. `--controller host:port` or `MEOWZ_CONTROLLER`
2. `external-controller` in the config given with `--config FILE` or `MEOWZ_CONFIG`
3. the MeowZ running as this user, from its file
4. `127.0.0.1:9090`

The API secret comes from `--secret-stdin`, else `MEOWZ_SECRET`, else the file
of the MeowZ at that address, else `secret` in the `--config` file.

```bash
meowz-cli status                                 # the MeowZ running as this user
meowz-cli --config /etc/meowz/config.yaml status
meowz-cli --controller 192.168.1.1:9090 status   # a MeowZ instance on another host
printf '%s\n' "$SECRET_FROM_A_VAULT" | meowz-cli --secret-stdin status
```

Rules for the secret:

- Never print, echo, log or paste the secret, and never put it on a command
  line: there is no `--secret` flag on purpose.
- Do not open the config file or MeowZ's controller file to show them to the
  user; they hold the secret, and the config holds node passwords. Let
  meowz-cli read them.
- A `401` means the secret is missing or wrong. Ask the user how to supply it.

When several MeowZ processes run as this user, meowz-cli lists them and asks for
`--controller`; ask the user which one they mean. A MeowZ running as root (a
system service, or one started with sudo for TUN) or as another user writes
its file for that user only: meowz-cli then has to run as that user too, such
as `sudo meowz-cli status`. Ask before using sudo.

If meowz-cli cannot connect, MeowZ is not running, or it runs without
`external-controller`, or on another address. Say so; do not start MeowZ
yourself unless the user asks.

## Reading state

These commands change nothing; run them freely.

```bash
meowz-cli status                      # version, mode, log level, TUN, ports, traffic totals
meowz-cli mode                        # without an argument these three only read
meowz-cli log-level
meowz-cli tun
meowz-cli group list                  # every group and the member it routes through
meowz-cli group show "Proxy"       # one group's members with their last delay
meowz-cli proxy list                  # every proxy, provider members too
meowz-cli proxy list --filter HK
meowz-cli proxy show "HK 01"          # type, UDP, delay history
meowz-cli rule list --filter google   # rules in match order, with their index
meowz-cli conn list                   # open connections: rule, destination, route
meowz-cli conn list --filter youtube
meowz-cli conn show 1a2b3c4d          # one connection with its notes; an id prefix works
meowz-cli dns query example.com
meowz-cli dns query example.com --type AAAA
meowz-cli dns cache --search example --limit 20
meowz-cli provider list               # proxy and rule providers, usage and expiry
meowz-cli subscription list
meowz-cli script list                 # active HTTP hooks in policy order per phase
meowz-cli script logs                 # recent MITM and script results
meowz-cli script logs --follow        # poll the current policy every second
meowz-cli script test reply.js --input fixture.json  # trusted files, local sibling meowz, can issue HTTP calls
meowz-cli logbook                     # notable engine events, newest first
meowz-cli logbook --level warning --limit 20
meowz-cli logbook --kind config       # config.reload, config.change
meowz-cli stats                       # bytes each proxy carried since MeowZ started
meowz-cli listeners
meowz-cli tailscale status            # Tailscale nodes: state, IPs, DERP, peer counts
meowz-cli tailscale status ts-office  # one node's details, auth URL and peer table
meowz-cli tailscale ping ts-office 100.64.0.2
meowz-cli log --level warning --count 50   # follow the log; --count makes it stop
meowz-cli traffic --count 5                # one sample per second
```

Add `--json` to any command to get what the API answered, for parsing:

```bash
meowz-cli --json group show "Proxy"
meowz-cli conn list --json
meowz-cli proxy list --json --filter JP
```

Text output puts names last, so names with CJK or emoji do not break the
columns. In `conn list` the route reads from the rule's target to the node that
dials: `Proxy > Auto > HK 01`. `delay` shows `-` before a first successful
test and `down` for a node that failed its last one.

### HTTP Capture

Use a controller with a secret and a full build. Start only for the requested traffic. HTTPS needs an existing MITM match. URLs and bodies can contain private data. The session stays in memory until replaced or cleared. Saving to disk is explicit. Use the UUID from `capture saved` for the saved-session examples.

```sh
meowz-cli capture start --host api.example.org --keyword /probe --seconds 180 --limit 100 --max-bytes 8388608 --body-bytes 65536
meowz-cli capture list
meowz-cli capture stop
meowz-cli capture show 0
meowz-cli capture export
meowz-cli capture save
meowz-cli capture saved
meowz-cli capture list --saved 4f79437e-9408-4b44-bbdd-816e985d629a
meowz-cli capture show 0 --saved 4f79437e-9408-4b44-bbdd-816e985d629a
meowz-cli capture export --saved 4f79437e-9408-4b44-bbdd-816e985d629a
meowz-cli capture clear
meowz-cli capture clear --saved 4f79437e-9408-4b44-bbdd-816e985d629a
```

### Answering "why does this go there?"

1. `meowz-cli conn list --filter <host>` shows the rule that matched and the
   route each connection took.
2. `meowz-cli conn show <id>` adds the connection's notes when the config sets
   `connection-notes: true`: DNS answers, the rule decision, each dial hop.
3. `meowz-cli rule list --filter <word>` finds the rule; its index is its place
   in match order.
4. `meowz-cli group show <group>` shows which member the group uses now.

### Answering "is something broken?"

`meowz-cli logbook` lists notable events, newest first: reloads, provider and
subscription updates, listener starts, network interface changes and
dialer-proxy chain changes, each with how often it repeated. `--level warning`
keeps only the failures. The logbook survives restarts, unlike
`meowz-cli log`.

```bash
meowz-cli --timeout 5 status          # is MeowZ up and answering at all?
meowz-cli logbook --level warning     # what failed, newest first
meowz-cli logbook --subject airport   # one provider, group or listener
meowz-cli logbook --before 812        # older entries; a full page prints this line
```

### Checking a dialer-proxy chain

`chain-health` dials a proxy through each member of a group, the way
`dialer-proxy` chains it, whether or not its config sets one, and tests each
member alone too. It records nothing: no delay, no verdict, no switch. Each
member gets one verdict:

- `reached`: the chain works through it; CHAIN is the chain's delay.
- `failed`: the member works alone, and other members carry the proxy, but
  this one does not: it blocks the proxy's server. Keep it out of the
  proxy's dialer group.
- `inconclusive`: it works alone, but no member carried the proxy: the
  proxy's own server is the likelier fault.
- `down`: it fails alone too, so it says nothing about the chain.
- `skipped`: a group, or the proxy itself.

```bash
meowz-cli chain-health home Auto      # can each member of Auto carry home?
meowz-cli chain-health home "HK 01"   # one front proxy
meowz-cli chain-health home Auto --url https://cp.cloudflare.com --probe-timeout 3000
meowz-cli --json chain-health home Auto
```

A proxy that cannot run over another proxy's stream, like hysteria2, is
refused (422). The check is TCP only.

## Changing state

These change how MeowZ routes or what it keeps. Tell the user what you are
about to change and get a yes first, unless they asked for exactly that
change.

```bash
meowz-cli mode global                 # rule | global | direct
meowz-cli group select "Proxy" "HK 01"
meowz-cli group unfix Auto            # url-test / fallback back to automatic
meowz-cli group test Auto             # delay-test every member
meowz-cli group test Auto --url https://cp.cloudflare.com --probe-timeout 3000
meowz-cli proxy test "HK 01"
meowz-cli proxy test "HK 01" --url https://cp.cloudflare.com --probe-timeout 3000
meowz-cli conn close 1a2b3c4d
meowz-cli conn close --all
meowz-cli dns flush
meowz-cli dns flush-fakeip
meowz-cli provider update airport
meowz-cli provider update reject-list --kind rule
meowz-cli provider check airport      # health-check a provider's nodes
meowz-cli subscription update airport
meowz-cli reload                      # the --config file, else the one MeowZ loaded
meowz-cli reload /etc/meowz/config.yaml
meowz-cli reload --force              # only when the user asks for it, see below
meowz-cli log-level debug
meowz-cli tun on
meowz-cli tailscale login ts-office
meowz-cli tailscale exit-node ts-office exit-us
meowz-cli tailscale exit-node ts-office --clear
meowz-cli tailscale logout ts-office
meowz-cli logbook clear
```

What to know before changing things:

- `group select` on a `select` group switches it and MeowZ remembers the pick
  across restarts. On a `url-test` group it pins that member: the group stops
  choosing on its own until `group unfix`, and a pinned member that goes down
  is routed around but stays pinned. On a `fallback` group the pin holds only
  while the member is up; MeowZ drops it once it sees the member down.
- `group test` on a `url-test` or `fallback` group clears its pin first, as
  mihomo does. To measure without unpinning, test members one by one with
  `proxy test`.
- `select` groups have nothing to unfix; `load-balance` and `relay` groups
  cannot be selected.
- `mode`, `log-level` and `tun` change the running MeowZ, not the config file.
  MeowZ keeps them in its in-memory copy of the config, though, and whatever
  saves that copy writes them into the file: a subscription update (by hand
  or on its timer), or a GUI saving the config. Until then a restart returns
  to the file's values. `reload` returns `log-level` and `tun` to the file's
  values, and `mode` only when the file sets `mode:`.
- `reload` sends the file's text to MeowZ and closes every open connection,
  like `conn close --all`. MeowZ refuses a file that does not parse. Otherwise
  it skips broken proxies, groups and rules with a warning and applies the
  rest, unless the config sets `strict: true`; check
  `meowz-cli logbook --kind config` afterwards. `--force` also applies a config
  whose strict checks, TUN, listeners or DNS fail; use it only when the user
  wants that.
- `conn close --all` drops every connection, the user's current calls and
  downloads included. `dns flush-fakeip` breaks open fake-IP flows.
- Provider and subscription updates fetch over the network and can take a
  minute. `provider check` runs the provider's `health-check:`; a provider
  with no block, or a block without `url`, is refused (there is nothing to
  probe with), so test its nodes with `proxy test`.
- `logbook clear` deletes the record for good.
- Subscription URLs carry access tokens: `subscription list` shows only their
  host. Never ask for or print the full URL.

## Errors

meowz-cli exits 0 on success and 1 on any failure, with the reason on stderr:

- `cannot reach MeowZ's controller at …`: MeowZ is down, or the address is wrong.
- `MeowZ wants the API secret (401)`: see Connecting.
- `MeowZ answered 400 …` / `404 …`: MeowZ refused the request; the message says
  why (unknown group or member, a member that is not in the group, a config
  that does not parse).
- `proxy test` exits 1 when the node fails the test; `group test` lists
  failed members as `failed` and still exits 0.

## Installing this skill

The desktop release archives (Windows, macOS, and Linux glibc and musl on x86_64
and aarch64) carry this skill as `skills/meowz-cli/`: copy that folder into the
agent's skills directory. `meowz-cli skill` prints this file, for a meowz-cli
installed another way:

```bash
mkdir -p ~/.claude/skills/meowz-cli
meowz-cli skill > ~/.claude/skills/meowz-cli/SKILL.md
```
